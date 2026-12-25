#include "darlingserver/rpc.h"
#include "mach/kern_return.h"
#include "mach/task_info.h"
#include <darlingserver/duct-tape/stubs.h>
#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/memory.h>
#include <darlingserver/duct-tape/psynch.h>
#include <darlingserver/duct-tape/hooks.internal.h>
#include <darlingserver/duct-tape/log.h>

#include <kern/task.h>
#include <kern/ipc_tt.h>
#include <kern/policy_internal.h>
#include <ipc/ipc_importance.h>
#include <kern/restartable.h>
#include <kern/sync_sema.h>
#include <mach/mach_traps.h>
#include <mach/mach_port.h>
#include <darlingserver/port-batch.h>
#include <mach/task_server.h>
#include <mach/task_special_ports.h>
#include <ipc/ipc_hash.h>
#include <ipc/ipc_entry.h>
#include <ipc/port.h>
#include <ipc/ipc_space.h>
#include <ipc/ipc_port.h>
#include <kern/ipc_kobject.h>
#include <ipc/ipc_object.h>
#include <kern/kalloc.h>
#include <kern/thread.h>
#include <darlingserver/duct-tape/thread.h>

#include <darlingserver/duct-tape/mach_sq.h>
#include <sys/proc_internal.h>
#include <kern/clock.h>
#include <sys/persona.h>
#include <stdlib.h>

#ifndef TASK_APPTYPE_APP_NONUI
#define TASK_APPTYPE_APP_NONUI TASK_APPTYPE_APP_TAL
#endif

struct dtape_spawn_port_actions {
	bool set_bootstrap;
	ipc_port_t bootstrap;
	ipc_port_t* registered;
	uint32_t registered_count;
};

static bool dtape_spawn_copy_port(uint32_t name, ipc_port_t* port) {
	*port = IP_NULL;
	if (name == MACH_PORT_NULL) {
		return true;
	}
	if (name == MACH_PORT_DEAD) {
		*port = IP_DEAD;
		return true;
	}

	ipc_object_t object;
	if (ipc_object_copyin(current_space(), name, MACH_MSG_TYPE_COPY_SEND, &object, 0, NULL,
	    IPC_OBJECT_COPYIN_FLAGS_SOFT_FAIL_IMMOVABLE_SEND) != KERN_SUCCESS) {
		return false;
	}
	if (object == IO_DEAD) {
		/* COPY_SEND on an existing dead name succeeds with this sentinel. */
		*port = IP_DEAD;
		return true;
	}
	if (!IO_VALID(object)) {
		return false;
	}

	ipc_port_t right = ip_object_to_port(object);
	// Spawn stashes a send right. The receive right retains its own guard.
	if (right->ip_immovable_send) {
		ipc_port_release_send(right);
		return false;
	}
	*port = right;
	return true;
}

static void dtape_spawn_release_port(ipc_port_t port) {
	if (IP_VALID(port)) {
		ipc_port_release_send(port);
	}
}

void dtape_spawn_port_actions_destroy(dtape_spawn_port_actions_t* actions) {
	if (!actions) {
		return;
	}
	dtape_spawn_release_port(actions->bootstrap);
	if (actions->registered) {
		for (uint32_t i = 0; i < actions->registered_count; i++) {
			dtape_spawn_release_port(actions->registered[i]);
		}
		kfree(actions->registered, actions->registered_count * sizeof(ipc_port_t));
	}
	free(actions);
}

int dtape_spawn_port_actions_prepare(const uint32_t* names, uint32_t bootstrap_count,
		uint32_t registered_count, dtape_spawn_port_actions_t** prepared) {
	*prepared = NULL;
	if (registered_count > TASK_PORT_REGISTER_MAX) {
		return -EINVAL;
	}
	dtape_spawn_port_actions_t* actions = calloc(1, sizeof(*actions));
	if (!actions) {
		return -ENOMEM;
	}
	actions->set_bootstrap = bootstrap_count != 0;
	if (registered_count) {
		const size_t bytes = registered_count * sizeof(ipc_port_t);
		actions->registered = kalloc(bytes);
		if (!actions->registered) {
			dtape_spawn_port_actions_destroy(actions);
			return -ENOMEM;
		}
		memset(actions->registered, 0, bytes);
		actions->registered_count = registered_count;
	}
	for (uint32_t i = 0; i < bootstrap_count; i++) {
		ipc_port_t port;
		if (!dtape_spawn_copy_port(names[i], &port)) {
			dtape_spawn_port_actions_destroy(actions);
			return -EINVAL;
		}
		dtape_spawn_release_port(actions->bootstrap);
		actions->bootstrap = port;
	}
	for (uint32_t i = 0; i < registered_count; i++) {
		if (!dtape_spawn_copy_port(names[bootstrap_count + i], &actions->registered[i])) {
			dtape_spawn_port_actions_destroy(actions);
			return -EINVAL;
		}
	}
	*prepared = actions;
	return 0;
}

int dtape_spawn_port_actions_apply(dtape_task_t* child, dtape_spawn_port_actions_t* actions) {
	task_t task = &child->xnu_task;
	if (actions->set_bootstrap) {
		kern_return_t result = task_set_special_port(task, TASK_BOOTSTRAP_PORT, actions->bootstrap);
		if (result != KERN_SUCCESS) {
			return result == KERN_FAILURE ? -ESRCH : -EINVAL;
		}
		actions->bootstrap = IP_NULL;
	}
	if (actions->registered_count) {
		kern_return_t result = mach_ports_register(task, actions->registered, actions->registered_count);
		if (result != KERN_SUCCESS) {
			return -EINVAL;
		}
		// The kernel consumed the send rights and the kalloc'd array.
		actions->registered = NULL;
		actions->registered_count = 0;
	}
	return 0;
}

struct dtape_proc {
	struct proc proc;
	dtape_task_t* task;
};

static struct dtape_proc* dtape_proc_for_proc(struct proc* proc) {
	return (struct dtape_proc*)((char*)proc - offsetof(struct dtape_proc, proc));
};

dtape_task_t* dtape_task_for_proc(struct proc* proc) {
	if (!proc) {
		return NULL;
	}
	return dtape_proc_for_proc(proc)->task;
};

task_t kernel_task = NULL;

// Keep the space locked through validation and commit. An entry can turn
// into a dead name, so also pin each live port with its own try-lock.
static ipc_space_t try_current_space(void) {
	ipc_space_t space = current_task()->itk_space;
	if (!lck_spin_try_lock(&space->is_lock_data)) return IS_NULL;
	if (is_active(space)) return space;
	is_write_unlock(space);
	return IS_NULL;
}

static bool try_self_target(ipc_space_t space, uint32_t target) {
	ipc_entry_t entry = ipc_entry_lookup(space, target);
	if (!entry || !(entry->ie_bits & MACH_PORT_TYPE_SEND)) return false;
	ipc_port_t port = ip_object_to_port(entry->ie_object);
	if (!ip_lock_try(port)) return false;
	bool valid = ip_active(port) && ip_kotype(port) == IKOT_TASK_CONTROL &&
		(task_t)ip_get_kobject(port) == current_task();
	ip_unlock(port);
	return valid;
}

static bool can_adjust_refs(ipc_entry_t entry, int32_t delta) {
	int64_t refs = IE_BITS_UREFS(entry->ie_bits);
	return refs > 0 && refs < MACH_PORT_UREFS_MAX && refs + delta > 0 && refs + delta < MACH_PORT_UREFS_MAX;
}

// ipc_entry_modified publishes shared-queue rights under a region lock.
// Exclude those ports before touching urefs, while ip_lock prevents enrollment.
bool dtape_try_port_refs(uint32_t target, uint32_t name, int32_t right, int32_t delta) {
	if (right != MACH_PORT_RIGHT_SEND) return false;
	ipc_space_t space = try_current_space();
	if (!space) return false;
	bool done = false;
	ipc_entry_t entry = ipc_entry_lookup(space, name);
	if (entry && (entry->ie_bits & MACH_PORT_TYPE_SEND) && can_adjust_refs(entry, delta) &&
	    try_self_target(space, target)) {
		ipc_port_t port = ip_object_to_port(entry->ie_object);
		if (ip_lock_try(port)) {
			if (ip_active(port) && !__atomic_load_n(&port->ip_sq, __ATOMIC_ACQUIRE)) {
				entry->ie_bits += delta;
				ipc_entry_modified(space, name, entry);
				done = true;
			}
			ip_unlock(port);
		}
	}
	is_write_unlock(space);
	return done;
}

bool dtape_try_port_batch(const uint32_t* names, uint32_t count) {
	if (!xsim_port_batch_size(count)) return false;
	ipc_space_t space = try_current_space();
	if (!space) return false;
	struct pending_ref {
		uint32_t name;
		int32_t delta;
		ipc_entry_t entry;
		ipc_port_t port;
	} refs[XSIM_PORT_BATCH_MAX];
	uint32_t used = 0;
	bool done = false;
	for (uint32_t i = 0; i < count; ++i) {
		uint32_t j = 0;
		while (j < used && refs[j].name != names[i]) ++j;
		if (j == used) {
			ipc_entry_t entry = ipc_entry_lookup(space, names[i]);
			if (!entry || !(entry->ie_bits & MACH_PORT_TYPE_SEND)) goto out;
			ipc_port_t port = ip_object_to_port(entry->ie_object);
			if (!ip_lock_try(port)) goto out;
			refs[used++] = (struct pending_ref){ names[i], 0, entry, port };
			if (!ip_active(port) || __atomic_load_n(&port->ip_sq, __ATOMIC_ACQUIRE)) goto out;
		}
		if (!can_adjust_refs(refs[j].entry, --refs[j].delta)) goto out;
	}
	for (uint32_t i = 0; i < used; ++i) {
		refs[i].entry->ie_bits += refs[i].delta;
		ipc_entry_modified(space, refs[i].name, refs[i].entry);
	}
	done = true;
out:
	while (used) {
		--used;
		ip_unlock(refs[used].port);
	}
	is_write_unlock(space);
	return done;
}

bool dtape_try_port_type(uint32_t target, uint32_t name, uint64_t address, int* result) {
	ipc_space_t space = try_current_space();
	if (!space) return false;
	ipc_entry_t entry = ipc_entry_lookup(space, name);
	mach_port_type_t type = 0;
	if (entry && entry->ie_request == IE_REQ_NONE &&
	    (entry->ie_bits & (MACH_PORT_TYPE_SEND | MACH_PORT_TYPE_RECEIVE)) && try_self_target(space, target)) {
		ipc_port_t port = ip_object_to_port(entry->ie_object);
		if (ip_lock_try(port)) {
			if (ip_active(port)) type = IE_BITS_TYPE(entry->ie_bits);
			ip_unlock(port);
		}
	}
	is_write_unlock(space);
	if (!type) return false;
	*result = copyout(&type, address, sizeof(type));
	return true;
}

bool dtape_try_self(enum dtape_self_kind kind, uint32_t* name) {
	task_t task = current_task();
	thread_t thread = current_thread();
	bool done = false;
	ipc_port_t port = IP_NULL;
	if (kind == DTAPE_SELF_THREAD) {
		if (!thread_mtx_try(thread)) return false;
		if (thread->ith_settable_self == thread->ith_thread_ports[THREAD_FLAVOR_CONTROL])
			port = thread->ith_self;
	} else {
		if (!lck_mtx_try_lock(&task->itk_lock_data)) return false;
		if (kind == DTAPE_SELF_HOST) port = task->itk_host;
		else if (task->itk_settable_self == task->itk_task_ports[TASK_FLAVOR_CONTROL])
			port = task->itk_self;
	}
	ipc_space_t space = try_current_space();
	if (space) {
		ipc_entry_t entry;
		mach_port_name_t existing;
		if (IP_VALID(port) && ipc_hash_lookup(space, ip_to_object(port), &existing, &entry) &&
		    IE_BITS_TYPE(entry->ie_bits) == MACH_PORT_TYPE_SEND && can_adjust_refs(entry, 1) &&
		    ip_lock_try(port)) {
			if (ip_active(port) && !__atomic_load_n(&port->ip_sq, __ATOMIC_ACQUIRE)) {
				// make_send followed by copyout into an existing send right
				// leaves the port reference and srights counts unchanged.
				if (kind != DTAPE_SELF_HOST) ++port->ip_mscount;
				++entry->ie_bits;
				ipc_entry_modified(space, existing, entry);
				if (kind == DTAPE_SELF_TASK) {
					dtape_task_t* dtask = dtape_task_for_xnu_task(task);
					__atomic_store_n(&dtask->cached_self_port_name, existing, __ATOMIC_RELEASE);
				}
				*name = existing;
				done = true;
			}
			ip_unlock(port);
		}
		is_write_unlock(space);
	}
	if (kind == DTAPE_SELF_THREAD) thread_mtx_unlock(thread);
	else itk_unlock(task);
	return done;
}

int dtape_mach_port_deallocate_batch(const uint32_t* names, uint32_t count) {
	if (!xsim_port_batch_size(count))
		return KERN_INVALID_ARGUMENT;
	ipc_space_t space = current_task()->itk_space;
	kern_return_t first_error = KERN_SUCCESS;
	// Each name represents one user reference. Never retry a partial batch.
	for (uint32_t i = 0; i < count; ++i) {
		kern_return_t result = mach_port_deallocate(space, names[i]);
		if (result != KERN_SUCCESS)
			dtape_log_error("port batch index=%u name=%u error=%d", i, names[i], result);
		if (first_error == KERN_SUCCESS)
			first_error = result;
	}
	return first_error;
}


/* Real identities for this server namespace. Each actual fork/exec creates
 * a new dtape task; XNU also increments its shared pidversion counter at
 * process creation and exec. Never inherit a donor identity version. */
static uint32_t dtape_next_pidversion;

void dtape_task_init(void) {
 dtape_sync_ipc_init();
	// this will assign to kernel_task
	dserver_rpc_architecture_t arch = dserver_rpc_architecture_invalid;

#if __x86_64__
	arch = dserver_rpc_architecture_x86_64;
#elif __i386__
	arch = dserver_rpc_architecture_i386;
#elif __aarch64__
	arch = dserver_rpc_architecture_arm64;
#elif __arm__
	arch = dserver_rpc_architecture_arm32;
#else
	#error Unknown architecture
#endif

	if (!dtape_task_create(NULL, 0, NULL, arch)) {
		panic("Failed to create kernel task");
	}
};

// The end of the addresses a 64-bit task can have memory at. XNU's MACH_VM_MAX_ADDRESS is that of the server's own
// architecture, and for ARM64 the 64 GiB of an iOS device, but programs live where the Linux host places them.
static mach_vm_offset_t dtape_task_max_address(dserver_rpc_architecture_t architecture) {
	if (architecture == dserver_rpc_architecture_x86_64) {
		return 0x00007FFFFFE00000ULL; // VM_MAX_PAGE_ADDRESS in mach/i386/vm_param.h
	}
#if __aarch64__
	return 1ULL << 48; // user space of an ARM64 Linux with 48-bit addresses
#else
	return MACH_VM_MAX_ADDRESS;
#endif
};

dtape_task_t* dtape_task_create(dtape_task_t* parent_task, uint32_t nsid, void* context, dserver_rpc_architecture_t architecture) {
	if (parent_task == NULL && nsid == 0 && kernel_task) {
		dtape_task_t* task = dtape_task_for_xnu_task(kernel_task);

		// don't acquire an additional reference;
		// the managing Task instance acquires ownership of the kernel task
		//task_reference(kernel_task);

		if (task->context) {
			panic("The kernel task already has a context");
		} else {
			task->context = context;
		}
		return task;
	}

	dtape_task_t* task = malloc(sizeof(dtape_task_t));
	if (!task) {
		return NULL;
	}

	task->context = context;
	task->saved_pid = nsid;
	task->architecture = architecture;
	task->has_sigexc = false;
	libsimple_lock_init(&task->sigexc_stop_lock);
	task->sigexc_stops = 0;
	task->sigexc_stop_signal = 0;
	task->sigexc_stop_unreported = false;
	task->dyld_info_addr = 0;
	task->dyld_info_length = 0;
	task->p_ident.eid = dtape_hooks->task_eternal_id(context);
	dtape_mutex_init(&task->dyld_info_lock);
	dtape_condvar_init(&task->dyld_info_condvar);
	memset(&task->credentials, 0, sizeof(task->credentials));
	dtape_task_credential_state_init(task);
	memset(&task->xnu_task, 0, sizeof(task->xnu_task));
	task->sq_region = NULL;
	task->sq_state = (dtape_sq_state_t){0};
	struct dtape_proc* dproc = malloc(sizeof(struct dtape_proc));
	if (!dproc) {
		free(task);
		return NULL;
	}
	memset(dproc, 0, sizeof(*dproc));
	dproc->task = task;
	task->bsd_proc = &dproc->proc;
	task->bsd_proc->p_pid = nsid;
	task->bsd_proc->p_pgrpid = nsid;
	task->bsd_proc->p_uniqueid = task->p_ident.eid;
	task->bsd_proc->p_csflags = 0;

	if (parent_task && parent_task->bsd_proc && parent_task->bsd_proc->p_pid == nsid) {
		// exec replaces the task of the same process; like XNU, the BSD identity survives exec
		struct proc* old = parent_task->bsd_proc;
		task->bsd_proc->p_ppid = old->p_ppid;
		task->bsd_proc->p_pgrpid = old->p_pgrpid;
		task->bsd_proc->p_uniqueid = old->p_uniqueid;
		task->bsd_proc->p_puniqueid = old->p_puniqueid;
	} else if (parent_task && parent_task->bsd_proc) {
		task->bsd_proc->p_ppid = parent_task->bsd_proc->p_pid;
		task->bsd_proc->p_puniqueid = parent_task->bsd_proc->p_uniqueid;
		task->bsd_proc->p_pgrpid = parent_task->bsd_proc->p_pgrpid;
	}

	if (architecture == dserver_rpc_architecture_x86_64 || architecture == dserver_rpc_architecture_arm64) {
		task->bsd_proc->p_flag |= P_LP64;
	}

	if (parent_task && parent_task->bsd_proc && parent_task->bsd_proc->p_pid == nsid) {
		task->bsd_proc->p_start = parent_task->bsd_proc->p_start;
	} else {
		clock_sec_t start_sec;
		clock_usec_t start_usec;
		clock_get_system_microtime(&start_sec, &start_usec);
		task->bsd_proc->p_start.tv_sec = start_sec;
		task->bsd_proc->p_start.tv_usec = start_usec;
	}

	task->xnu_task.bsd_info = task->bsd_proc;

 task->exec_nano = task->pending_nano = 0;
 task->pending_apptype = task->pending_role = 0;
 task->spawn_metadata_pending = false;
 task->sync_ipc_loops = NULL;
 task->dataless_policy = 1;
 task->cached_self_port_name = 0;

	// this next section uses code adapted from XNU's task_create_internal() in osfmk/kern/task.c

	os_ref_init(&task->xnu_task.ref_count, NULL);

	lck_mtx_init(&task->xnu_task.lock, LCK_GRP_NULL, LCK_ATTR_NULL);
	queue_init(&task->xnu_task.threads);

	task->xnu_task.active = true;

	task->xnu_task.map = dtape_vm_map_create(task);
	if (!task->xnu_task.map ||
	    (parent_task && parent_task->bsd_proc->p_pid != nsid &&
	     !dtape_vm_map_inherit_shared_entries(task->xnu_task.map, parent_task->xnu_task.map))) {
		if (task->xnu_task.map) {
			dtape_vm_map_destroy(task->xnu_task.map);
		}
		lck_mtx_destroy(&task->xnu_task.lock, LCK_GRP_NULL);
		free(dproc);
		free(task);
		return NULL;
	}

	queue_init(&task->xnu_task.semaphore_list);

	ipc_task_init(&task->xnu_task, parent_task ? &parent_task->xnu_task : NULL);

	if (parent_task) {
		task_importance_init_from_parent(&task->xnu_task, &parent_task->xnu_task);
	}

	/* XNU task_policy.c:2198-2205 preserves role across exec. Only a
  * same-PID replacement consumes metadata staged by its own caller. */
 if (parent_task) {
  task_lock(&parent_task->xnu_task);
  task->dataless_policy = parent_task->dataless_policy;
  task->xnu_task.requested_policy.trp_apptype = parent_task->xnu_task.requested_policy.trp_apptype;
  /* XNU task_policy.c:748-756: only a real fork transforms Adaptive.
   * A same-PID exec copy keeps the selected application type. */
  if (parent_task->saved_pid != nsid &&
      task->xnu_task.requested_policy.trp_apptype == TASK_APPTYPE_DAEMON_ADAPTIVE)
   task->xnu_task.requested_policy.trp_apptype = parent_task->xnu_task.requested_policy.trp_boosted ?
     TASK_APPTYPE_DAEMON_INTERACTIVE : TASK_APPTYPE_DAEMON_BACKGROUND;
  if (parent_task->saved_pid == nsid) {
   task->xnu_task.requested_policy.trp_role = parent_task->xnu_task.requested_policy.trp_role;
   if (parent_task->spawn_metadata_pending) {
    if (parent_task->pending_apptype)
     task->xnu_task.requested_policy.trp_apptype = parent_task->pending_apptype;
    if (parent_task->pending_role)
     task->xnu_task.requested_policy.trp_role = parent_task->pending_role;
    task->exec_nano = parent_task->pending_nano & 1;
    if (parent_task->pending_nano & 2)
     task->dataless_policy = ((parent_task->pending_nano >> 2) & 3) == 2 ? 2 : 1;
    parent_task->spawn_metadata_pending = false;
   }
  }
  task->xnu_task.effective_policy.tep_role = task->xnu_task.requested_policy.trp_role;
  task_unlock(&parent_task->xnu_task);
 }

 // this is a hack to force all tasks to have an IPC importance structure associated with them
	// since i'm not sure where it's normally acquired in XNU.
	// (this is necessary ipc_importance_send() needs the task to have a valid `task_imp_base`)
	if (task->xnu_task.task_imp_base == IIT_NULL) {
		ipc_importance_task_t imp = ipc_importance_for_task(&task->xnu_task, false);
		// the new IPC importance structure has 2 references:
		//   * one that the task gets,
		//   * and another one that we (the caller) get
		// we don't actually want a reference; we only want the task to have one.
		ipc_importance_task_release(imp);
	}

	/* Store the XNU daemon importance flags using the existing real IPC
  * importance object. Scheduling remains the accepted uniform no-op model.
  * xnu-12377.1.9 task_policy.c:2086-2112. */
 /* Observed APP_DEFAULT (0x100) and APP_NONUI (0x200): XNU task_policy.c:2073-2084 and
  * 1094-1107. Both share the live-donor/denap-receiver arm, while APP_NONUI keeps
  * TASK_APPTYPE_APP_NONUI (TASK_APPTYPE_APP_TAL=6) as trp_apptype and role 0 when unspecified. */
 if (task->xnu_task.requested_policy.trp_apptype == TASK_APPTYPE_APP_DEFAULT ||
     task->xnu_task.requested_policy.trp_apptype == TASK_APPTYPE_APP_NONUI) {
  ipc_importance_task_mark_donor(task->xnu_task.task_imp_base, false);
  ipc_importance_task_mark_live_donor(task->xnu_task.task_imp_base, true);
  ipc_importance_task_mark_receiver(task->xnu_task.task_imp_base, false);
#if defined(XNU_TARGET_OS_OSX)
  ipc_importance_task_mark_denap_receiver(task->xnu_task.task_imp_base, true);
#endif
  task->xnu_task.effective_policy.tep_live_donor = 1;
  ipc_importance_task_update_live_donor(task->xnu_task.task_imp_base);
 } else if (task->xnu_task.requested_policy.trp_apptype == TASK_APPTYPE_DAEMON_INTERACTIVE ||
     task->xnu_task.requested_policy.trp_apptype == TASK_APPTYPE_DAEMON_ADAPTIVE ||
     task->xnu_task.requested_policy.trp_apptype == TASK_APPTYPE_DAEMON_STANDARD ||
     task->xnu_task.requested_policy.trp_apptype == TASK_APPTYPE_DAEMON_BACKGROUND) {
  ipc_importance_task_mark_donor(task->xnu_task.task_imp_base,
      task->xnu_task.requested_policy.trp_apptype == TASK_APPTYPE_DAEMON_INTERACTIVE ||
      task->xnu_task.requested_policy.trp_apptype == TASK_APPTYPE_DAEMON_STANDARD);
  ipc_importance_task_mark_live_donor(task->xnu_task.task_imp_base, false);
  ipc_importance_task_mark_denap_receiver(task->xnu_task.task_imp_base, false);
  ipc_importance_task_mark_receiver(task->xnu_task.task_imp_base,
      task->xnu_task.requested_policy.trp_apptype == TASK_APPTYPE_DAEMON_ADAPTIVE);
 }

 if (parent_task != NULL) {
  task_lock(&parent_task->xnu_task);
		task->credentials = parent_task->credentials;
		if (parent_task->saved_pid == nsid) xsim_credentials_exec(&task->credentials);
		else dtape_task_credential_state_fork(task, parent_task);
		task->xnu_task.sec_token = parent_task->xnu_task.sec_token;
		task->xnu_task.audit_token = parent_task->xnu_task.audit_token;
		task_unlock(&parent_task->xnu_task);
	} else {
		task->xnu_task.sec_token = KERNEL_SECURITY_TOKEN;
		task->xnu_task.audit_token = KERNEL_AUDIT_TOKEN;
	}

	task->xnu_task.audit_token.val[5] = task->saved_pid;
	if (nsid != 0) {
		uint32_t previous = task->xnu_task.audit_token.val[7], generation;
		do {
			generation = __atomic_add_fetch(&dtape_next_pidversion, 1, __ATOMIC_RELAXED);
		} while (generation == 0 || generation == previous);
		task->xnu_task.audit_token.val[7] = generation;
		task->bsd_proc->p_idversion = generation;
		/* No Darwin audit-session backend. These are the exact
		 * AU_DEFAUDITID/AU_DEFAUDITSID values in pinned bsm/audit.h.
		 * The full header has an unsupported circular ucred dependency. */
		task->xnu_task.audit_token.val[0] = (uint32_t)-1;
		task->xnu_task.audit_token.val[6] = 0;
	}

	if (architecture == dserver_rpc_architecture_x86_64 || architecture == dserver_rpc_architecture_arm64) {
		task_set_64Bit_addr(&task->xnu_task);
		task_set_64Bit_data(&task->xnu_task);
		task->xnu_task.map->max_offset = dtape_task_max_address(architecture);
	} else {
		// the IPC code tells a 32-bit task from a 64-bit one by the size of its map,
		// and lays out out-of-line message descriptors (and their user-space size) to match
		task->xnu_task.map->max_offset = VM_MAX_ADDRESS;
	}

	ipc_task_enable(&task->xnu_task);

	dtape_psynch_task_init(task);

	if (parent_task == NULL && nsid == 0) {
		if (kernel_task) {
			panic("Another kernel task has been created");
		}

		kernel_task = &task->xnu_task;
	}

	return task;
};

void proc_getexecutableuuid(proc_t proc, unsigned char* uuid, unsigned long size) {
	if (size < sizeof(proc->p_uuid)) {
		return;
	}

	// Reuse the registered process's mapped UUID, including after SETEXEC.
	extern int xsim_registered_executable_uuid(void*, int32_t, uint8_t[16]);
	dtape_task_t* task = dtape_task_for_proc(proc);
	if (xsim_registered_executable_uuid(task->context, task->saved_pid, uuid) != 0) {
		memset(uuid, 0, sizeof(proc->p_uuid));
	}
}

int proc_pidversion(proc_t proc) {
	return proc->p_idversion;
}

uint64_t proc_uniqueid(proc_t proc) {
	return proc->p_uniqueid;
}

void dtape_task_get_proc_identifiers(dtape_task_t* task, uint64_t* unique_id,
	uint64_t* parent_unique_id, int32_t* pid_version) {
	proc_t proc = task->bsd_proc;
	*unique_id = proc_uniqueid(proc);
	*parent_unique_id = proc->p_puniqueid;
	*pid_version = proc_pidversion(proc);
}

uint32_t dtape_task_pidversion(dtape_task_t* task) {
	return proc_pidversion(task->bsd_proc);
}

uint32_t proc_persona_id(proc_t proc) {
	return persona_id_from_proc(proc);
}

uint32_t proc_getuid(proc_t proc) {
	struct xsim_credentials credentials;
	if (dtape_task_credential_snapshot(dtape_task_for_proc(proc), &credentials)) return UINT32_MAX;
	return credentials.uid[XSIM_REAL_ID];
}

uint32_t proc_getgid(proc_t proc) {
	struct xsim_credentials credentials;
	if (dtape_task_credential_snapshot(dtape_task_for_proc(proc), &credentials)) return UINT32_MAX;
	return credentials.gid[XSIM_REAL_ID];
}

void dtape_task_destroy(dtape_task_t* task) {
	dtape_log_debug("%d: task being destroyed", task->saved_pid);

	dtape_psynch_task_destroy(task);

	// this next section uses code adapted from XNU's task_deallocate() in osfmk/kern/task.c

	task_lock(&task->xnu_task);
	task->xnu_task.active = false;
	ipc_task_disable(&task->xnu_task);
	task_unlock(&task->xnu_task);

	dtape_sync_ipc_task_dying(task);
	task_remove_turnstile_watchports(&task->xnu_task);
	semaphore_destroy_all(&task->xnu_task);

	ipc_space_terminate(task->xnu_task.itk_space);
	dtape_sq_task_destroy(task);

	ipc_task_terminate(&task->xnu_task);

	dtape_vm_map_destroy(task->xnu_task.map);

	is_release(task->xnu_task.itk_space);

	lck_mtx_destroy(&task->xnu_task.lock, LCK_GRP_NULL);

	free(dtape_proc_for_proc(task->bsd_proc));
	dtape_hooks->task_context_dispose(task->context);

	free(task);
};

/* Every process credential change publishes the task tokens and a new
 * credential version. The caller holds the task lock. */
void dtape_task_sync_credentials(dtape_task_t* task) {
	task->xnu_task.audit_token.val[1] = task->credentials.uid[XSIM_EFFECTIVE_ID];
	task->xnu_task.audit_token.val[2] = task->credentials.gid[XSIM_EFFECTIVE_ID];
	task->xnu_task.audit_token.val[3] = task->credentials.uid[XSIM_REAL_ID];
	task->xnu_task.audit_token.val[4] = task->credentials.gid[XSIM_REAL_ID];
	task->xnu_task.sec_token.val[0] = task->credentials.uid[XSIM_EFFECTIVE_ID];
	task->xnu_task.sec_token.val[1] = task->credentials.gid[XSIM_EFFECTIVE_ID];
	task->credential_state.version++;
	dtape_sq_task_tokens_changed_locked(task);
}

int dtape_task_uidgid(dtape_task_t* task, int new_uid, int new_gid, int* old_uid, int* old_gid) {
	task_lock(&task->xnu_task);
	if (old_uid) *old_uid = task->credentials.uid[XSIM_REAL_ID];
	if (old_gid) *old_gid = task->credentials.gid[XSIM_REAL_ID];
	struct xsim_credentials next = task->credentials;
	uint32_t value = 0;
	int result = 0;
	/* Legacy paired initialization is atomic and checks the original caller's
	 * privilege for both requested updates. Typed setters use separate calls. */
	if (new_gid >= 0) result = xsim_credentials_apply(&next, XSIM_SETGID, (uint32_t)new_gid, UINT32_MAX, &value);
	if (!result && new_uid >= 0) result = xsim_credentials_apply(&next, XSIM_SETUID, (uint32_t)new_uid, UINT32_MAX, &value);
	if (!result) {
		task->credentials = next;
		dtape_task_sync_credentials(task);
	}
	task_unlock(&task->xnu_task);
	return result;
}

void dtape_task_initialize_credentials(dtape_task_t* task, const struct xsim_credentials* initial) {
	task_lock(&task->xnu_task);
	task->credentials = *initial;
	dtape_task_sync_credentials(task);
	task_unlock(&task->xnu_task);
}

int dtape_task_credential_snapshot(dtape_task_t* task, struct xsim_credentials* out) {
	task_lock(&task->xnu_task);
	int result = !task->xnu_task.active ? -3 : task->credentials.flags & XSIM_CRED_FORK_UNRESOLVED ? -45 : 0;
	if (!result) *out = task->credentials;
	task_unlock(&task->xnu_task);
	return result;
}

void dtape_task_retain(dtape_task_t* task) {
	task_reference(&task->xnu_task);
};

void dtape_task_release(dtape_task_t* task) {
	task_deallocate(&task->xnu_task);
};

void dtape_task_dying(dtape_task_t* task) {
	// Process death precedes the final task reference. Vouchers in this
	// IPC space can themselves retain task identities, so waiting for
	// dtape_task_destroy would leave a reference cycle.
	// Like XNU task_terminate_internal, disable the task under its lock,
	// then reap synchronizers and the IPC space with nothing locked.
	task_lock(&task->xnu_task);
	task->xnu_task.active = false;
	ipc_task_disable(&task->xnu_task);
	task_unlock(&task->xnu_task);

	dtape_sync_ipc_task_dying(task);
	task_remove_turnstile_watchports(&task->xnu_task);
	semaphore_destroy_all(&task->xnu_task);
	ipc_space_terminate(task->xnu_task.itk_space);
};

void dtape_task_set_dyld_info(dtape_task_t* task, uint64_t address, uint64_t length) {
	dtape_mutex_lock(&task->dyld_info_lock);
	dtape_log_debug("setting dyld info to %llu bytes at %llx", length, address);
	task->dyld_info_addr = address;
	task->dyld_info_length = length;
	dtape_mutex_unlock(&task->dyld_info_lock);
	dtape_condvar_signal(&task->dyld_info_condvar, SIZE_MAX);
};

void dtape_task_set_sigexc_enabled(dtape_task_t* task, bool enabled) {
	// FIXME: we should probably have a lock for this
	task->has_sigexc = enabled;
};

void dtape_task_sigexc_stop_begin(dtape_task_t* task, int bsd_signal_number) {
	libsimple_lock_lock(&task->sigexc_stop_lock);
	++task->sigexc_stops;
	task->sigexc_stop_signal = bsd_signal_number;
	task->sigexc_stop_unreported = true;
	libsimple_lock_unlock(&task->sigexc_stop_lock);
};

void dtape_task_sigexc_stop_end(dtape_task_t* task) {
	libsimple_lock_lock(&task->sigexc_stop_lock);
	if (task->sigexc_stops > 0 && --task->sigexc_stops == 0) {
		task->sigexc_stop_unreported = false;
	}
	libsimple_lock_unlock(&task->sigexc_stop_lock);
};

bool dtape_task_take_sigexc_stop(dtape_task_t* task, int* bsd_signal_number) {
	bool stopped;

	libsimple_lock_lock(&task->sigexc_stop_lock);
	stopped = task->sigexc_stops > 0 && task->sigexc_stop_unreported;
	if (stopped) {
		task->sigexc_stop_unreported = false;
		*bsd_signal_number = task->sigexc_stop_signal;
	}
	libsimple_lock_unlock(&task->sigexc_stop_lock);
	return stopped;
};

bool dtape_task_try_resume(dtape_task_t* task) {
	if (task->xnu_task.user_stop_count) {
		dtape_log_debug("sigexc target task is stopped (%d), resuming", task->xnu_task.user_stop_count);
		return task_resume(&task->xnu_task) == KERN_SUCCESS;
	}
	return false;
};

void task_deallocate(task_t xtask) {
	if (xtask == TASK_NULL) {
		return;
	}

	dtape_task_t* task = dtape_task_for_xnu_task(xtask);
	os_ref_count_t count = os_ref_release(&xtask->ref_count);
	if (count > 0) {
		// IPC importance info might be holding the last reference on the task
		if (count == 1) {
			if (IIT_NULL != task->xnu_task.task_imp_base) {
				ipc_importance_disconnect_task(&task->xnu_task);
			}
		}
		return;
	}
	dtape_task_destroy(task);
};

int pid_from_task(task_t xtask) {
	dtape_task_t* task = dtape_task_for_xnu_task(xtask);
	return task->saved_pid;
};

uint64_t get_task_uniqueid(task_t task) {
	const struct proc* proc = task->bsd_info;
	return proc ? proc->p_uniqueid : UINT64_MAX;
}

int get_task_version(task_t task) {
	const struct proc* proc = task->bsd_info;
	return proc ? proc->p_idversion : INT_MAX;
}

boolean_t task_is_app(task_t task) {
	unsigned int type = task->requested_policy.trp_apptype;
	return type == TASK_APPTYPE_APP_DEFAULT || type == TASK_APPTYPE_APP_TAL;
}

bool task_set_ca_client_wi(task_t task, boolean_t set) {
	task_lock(task);
	bool available = !(task->t_flags & TF_CA_CLIENT_WI);
	if (set) {
		task->t_flags |= TF_CA_CLIENT_WI;
	} else {
		task->t_flags &= ~TF_CA_CLIENT_WI;
	}
	task_unlock(task);
	return !set || available;
}

int proc_get_effective_task_policy(task_t task, int flavor) {
	dtape_stub();
	if (flavor == TASK_POLICY_ROLE) {
		task_lock(task);
  int role = task->effective_policy.tep_role;
  task_unlock(task);
  return role;
	} else {
		panic("Unimplemented proc_get_effective_task_policy flavor: %d", flavor);
	}
};

int task_pid(task_t task) {
	return pid_from_task(task);
};

void task_policy_update_complete_unlocked(task_t task, task_pend_token_t pend_token) {
	dtape_stub_safe();
};

void task_port_notify(mach_msg_header_t* msg) {
	dtape_stub();
};

void task_port_with_flavor_notify(mach_msg_header_t* msg) {
	dtape_stub();
};

boolean_t task_suspension_notify(mach_msg_header_t* request_header) {
	dtape_stub();
	return FALSE;
};

void task_update_boost_locked(task_t task, boolean_t boost_active, task_pend_token_t pend_token) {
	dtape_stub_safe();
};

/* Ported from the pinned Darling XNU task watch implementation. Modern
 * semantics checked against xnu-12377.1.9 osfmk/kern/task.c:4643-5050.
 * The IPC port hooks are compiled upstream; previously this deallocator was
 * a stub. Scheduler donation is disabled explicitly in ipc_port.c. */
static os_ref_count_t
task_add_turnstile_watchports_locked(
	task_t                      task,
	struct task_watchports      *watchports,
	struct task_watchport_elem  **previous_elem_array,
	ipc_port_t                  *portwatch_ports,
	uint32_t                    portwatch_count);

static os_ref_count_t
task_remove_turnstile_watchports_locked(
	task_t                 task,
	struct task_watchports *watchports,
	ipc_port_t             *port_freelist);

static struct task_watchports *
task_watchports_alloc_init(
	task_t        task,
	thread_t      thread,
	uint32_t      count);

static void
task_watchports_deallocate(
	struct task_watchports *watchports);

os_refgrp_decl(static, task_watchports_refgrp, "task_watchports", NULL);

/*
 *	task_add_turnstile_watchports:
 *		Setup watchports to boost the main thread of the task.
 *
 *	Arguments:
 *		task: task being spawned
 *		thread: main thread of task
 *		portwatch_ports: array of watchports
 *		portwatch_count: number of watchports
 *
 *	Conditions:
 *		Nothing locked.
 */
void
task_add_turnstile_watchports(
	task_t          task,
	thread_t        thread,
	ipc_port_t      *portwatch_ports,
	uint32_t        portwatch_count)
{
	struct task_watchports *watchports = NULL;
	struct task_watchport_elem *previous_elem_array[TASK_MAX_WATCHPORT_COUNT] = {};
	os_ref_count_t refs;

	/* Check if the task has terminated */
	if (!task->active) {
		return;
	}

	assert(portwatch_count <= TASK_MAX_WATCHPORT_COUNT);

	watchports = task_watchports_alloc_init(task, thread, portwatch_count);

	/* Lock the ipc space */
	is_write_lock(task->itk_space);

	/* Setup watchports to boost the main thread */
	refs = task_add_turnstile_watchports_locked(task,
	    watchports, previous_elem_array, portwatch_ports,
	    portwatch_count);

	/* Drop the space lock */
	is_write_unlock(task->itk_space);

	if (refs == 0) {
		task_watchports_deallocate(watchports);
	}

	/* Drop the ref on previous_elem_array */
	for (uint32_t i = 0; i < portwatch_count && previous_elem_array[i] != NULL; i++) {
		task_watchport_elem_deallocate(previous_elem_array[i]);
	}
}

/*
 *	task_remove_turnstile_watchports:
 *		Clear all turnstile boost on the task from watchports.
 *
 *	Arguments:
 *		task: task being terminated
 *
 *	Conditions:
 *		Nothing locked.
 */
void
task_remove_turnstile_watchports(
	task_t          task)
{
	os_ref_count_t refs = TASK_MAX_WATCHPORT_COUNT;
	struct task_watchports *watchports = NULL;
	ipc_port_t port_freelist[TASK_MAX_WATCHPORT_COUNT] = {};
	uint32_t portwatch_count;

	/* Lock the ipc space */
	is_write_lock(task->itk_space);

	/* Check if watchport boost exist */
	if (task->watchports == NULL) {
		is_write_unlock(task->itk_space);
		return;
	}
	watchports = task->watchports;
	portwatch_count = watchports->tw_elem_array_count;

	refs = task_remove_turnstile_watchports_locked(task, watchports,
	    port_freelist);

	is_write_unlock(task->itk_space);

	/* Drop all the port references */
	for (uint32_t i = 0; i < portwatch_count && port_freelist[i] != NULL; i++) {
		ip_release(port_freelist[i]);
	}

	/* Clear the task and thread references for task_watchport */
	if (refs == 0) {
		task_watchports_deallocate(watchports);
	}
}

/*
 *	task_transfer_turnstile_watchports:
 *		Transfer all watchport turnstile boost from old task to new task.
 *
 *	Arguments:
 *		old_task: task calling exec
 *		new_task: new exec'ed task
 *		thread: main thread of new task
 *
 *	Conditions:
 *		Nothing locked.
 */
void
task_transfer_turnstile_watchports(
	task_t   old_task,
	task_t   new_task,
	thread_t new_thread)
{
	struct task_watchports *old_watchports = NULL;
	struct task_watchports *new_watchports = NULL;
	os_ref_count_t old_refs = TASK_MAX_WATCHPORT_COUNT;
	os_ref_count_t new_refs = TASK_MAX_WATCHPORT_COUNT;
	uint32_t portwatch_count;

	if (old_task->watchports == NULL || !new_task->active) {
		return;
	}

	/* Get the watch port count from the old task */
	is_write_lock(old_task->itk_space);
	if (old_task->watchports == NULL) {
		is_write_unlock(old_task->itk_space);
		return;
	}

	portwatch_count = old_task->watchports->tw_elem_array_count;
	is_write_unlock(old_task->itk_space);

	new_watchports = task_watchports_alloc_init(new_task, new_thread, portwatch_count);

	/* Lock the ipc space for old task */
	is_write_lock(old_task->itk_space);

	/* Lock the ipc space for new task */
	is_write_lock(new_task->itk_space);

	/* Check if watchport boost exist */
	if (old_task->watchports == NULL || !new_task->active) {
		is_write_unlock(new_task->itk_space);
		is_write_unlock(old_task->itk_space);
		(void)task_watchports_release(new_watchports);
		task_watchports_deallocate(new_watchports);
		return;
	}

	old_watchports = old_task->watchports;
	assert(portwatch_count == old_task->watchports->tw_elem_array_count);

	/* Setup new task watchports */
	new_task->watchports = new_watchports;

	for (uint32_t i = 0; i < portwatch_count; i++) {
		ipc_port_t port = old_watchports->tw_elem[i].twe_port;

		if (!IP_VALID(port)) {
			task_watchport_elem_clear(&new_watchports->tw_elem[i]);
			continue;
		}

		/* Lock the port and check if it has the entry */
		ip_lock(port);
		imq_lock(&port->ip_messages);

		task_watchport_elem_init(&new_watchports->tw_elem[i], new_task, port);

		if (ipc_port_replace_watchport_elem_conditional_locked(port,
		    &old_watchports->tw_elem[i], &new_watchports->tw_elem[i]) == KERN_SUCCESS) {
			task_watchport_elem_clear(&old_watchports->tw_elem[i]);

			task_watchports_retain(new_watchports);
			old_refs = task_watchports_release(old_watchports);

			/* Check if all ports are cleaned */
			if (old_refs == 0) {
				old_task->watchports = NULL;
			}
		} else {
			task_watchport_elem_clear(&new_watchports->tw_elem[i]);
		}
		/* mqueue and port unlocked by ipc_port_replace_watchport_elem_conditional_locked */
	}

	/* Drop the reference on new task_watchports struct returned by task_watchports_alloc_init */
	new_refs = task_watchports_release(new_watchports);
	if (new_refs == 0) {
		new_task->watchports = NULL;
	}

	is_write_unlock(new_task->itk_space);
	is_write_unlock(old_task->itk_space);

	/* Clear the task and thread references for old_watchport */
	if (old_refs == 0) {
		task_watchports_deallocate(old_watchports);
	}

	/* Clear the task and thread references for new_watchport */
	if (new_refs == 0) {
		task_watchports_deallocate(new_watchports);
	}
}

/*
 *	task_add_turnstile_watchports_locked:
 *		Setup watchports to boost the main thread of the task.
 *
 *	Arguments:
 *		task: task to boost
 *		watchports: watchport structure to be attached to the task
 *		previous_elem_array: an array of old watchport_elem to be returned to caller
 *		portwatch_ports: array of watchports
 *		portwatch_count: number of watchports
 *
 *	Conditions:
 *		ipc space of the task locked.
 *		returns array of old watchport_elem in previous_elem_array
 */
static os_ref_count_t
task_add_turnstile_watchports_locked(
	task_t                      task,
	struct task_watchports      *watchports,
	struct task_watchport_elem  **previous_elem_array,
	ipc_port_t                  *portwatch_ports,
	uint32_t                    portwatch_count)
{
	os_ref_count_t refs = TASK_MAX_WATCHPORT_COUNT;

	/* Check if the task is still active */
	if (!task->active) {
		refs = task_watchports_release(watchports);
		return refs;
	}

	assert(task->watchports == NULL);
	task->watchports = watchports;

	for (uint32_t i = 0, j = 0; i < portwatch_count; i++) {
		ipc_port_t port = portwatch_ports[i];

		task_watchport_elem_init(&watchports->tw_elem[i], task, port);
		if (!IP_VALID(port)) {
			task_watchport_elem_clear(&watchports->tw_elem[i]);
			continue;
		}

		ip_lock(port);
		imq_lock(&port->ip_messages);

		/* Check if port is in valid state to be setup as watchport */
		if (ipc_port_add_watchport_elem_locked(port, &watchports->tw_elem[i],
		    &previous_elem_array[j]) != KERN_SUCCESS) {
			task_watchport_elem_clear(&watchports->tw_elem[i]);
			continue;
		}
		/* port and mqueue unlocked on return */

		ip_reference(port);
		task_watchports_retain(watchports);
		if (previous_elem_array[j] != NULL) {
			j++;
		}
	}

	/* Drop the reference on task_watchport struct returned by os_ref_init */
	refs = task_watchports_release(watchports);
	if (refs == 0) {
		task->watchports = NULL;
	}

	return refs;
}

/*
 *	task_remove_turnstile_watchports_locked:
 *		Clear all turnstile boost on the task from watchports.
 *
 *	Arguments:
 *		task: task to remove watchports from
 *		watchports: watchports structure for the task
 *		port_freelist: array of ports returned with ref to caller
 *
 *
 *	Conditions:
 *		ipc space of the task locked.
 *		array of ports with refs are returned in port_freelist
 */
static os_ref_count_t
task_remove_turnstile_watchports_locked(
	task_t                 task,
	struct task_watchports *watchports,
	ipc_port_t             *port_freelist)
{
	os_ref_count_t refs = TASK_MAX_WATCHPORT_COUNT;

	for (uint32_t i = 0, j = 0; i < watchports->tw_elem_array_count; i++) {
		ipc_port_t port = watchports->tw_elem[i].twe_port;
		if (!IP_VALID(port)) {
			continue;
		}

		/* Lock the port and check if it has the entry */
		ip_lock(port);
		imq_lock(&port->ip_messages);
		if (ipc_port_clear_watchport_elem_internal_conditional_locked(port,
		    &watchports->tw_elem[i]) == KERN_SUCCESS) {
			task_watchport_elem_clear(&watchports->tw_elem[i]);
			port_freelist[j++] = port;
			refs = task_watchports_release(watchports);

			/* Check if all ports are cleaned */
			if (refs == 0) {
				task->watchports = NULL;
				break;
			}
		}
		/* mqueue and port unlocked by ipc_port_clear_watchport_elem_internal_conditional_locked */
	}
	return refs;
}

/*
 *	task_watchports_alloc_init:
 *		Allocate and initialize task watchport struct.
 *
 *	Conditions:
 *		Nothing locked.
 */
static struct task_watchports *
task_watchports_alloc_init(
	task_t        task,
	thread_t      thread,
	uint32_t      count)
{
	struct task_watchports *watchports = malloc(sizeof(struct task_watchports) +
	    count * sizeof(struct task_watchport_elem));

	if (!watchports) panic("watchports transfer allocation failed");
	task_reference(task);
	thread_reference(thread);
	watchports->tw_task = task;
	watchports->tw_thread = thread;
	watchports->tw_elem_array_count = count;
	os_ref_init(&watchports->tw_refcount, &task_watchports_refgrp);

	return watchports;
}

/*
 *	task_watchports_deallocate:
 *		Deallocate task watchport struct.
 *
 *	Conditions:
 *		Nothing locked.
 */
static void
task_watchports_deallocate(
	struct task_watchports *watchports)
{
	uint32_t portwatch_count = watchports->tw_elem_array_count;

	task_deallocate(watchports->tw_task);
	thread_deallocate(watchports->tw_thread);
	(void)portwatch_count;
	free(watchports);
}

/*
 *	task_watchport_elem_deallocate:
 *		Deallocate task watchport element and release its ref on task_watchport.
 *
 *	Conditions:
 *		Nothing locked.
 */
void
task_watchport_elem_deallocate(
	struct task_watchport_elem *watchport_elem)
{
	os_ref_count_t refs = TASK_MAX_WATCHPORT_COUNT;
	task_t task = watchport_elem->twe_task;
	struct task_watchports *watchports = NULL;
	ipc_port_t port = NULL;

	assert(task != NULL);

	/* Take the space lock to modify the elememt */
	is_write_lock(task->itk_space);

	watchports = task->watchports;
	assert(watchports != NULL);

	port = watchport_elem->twe_port;
	assert(port != NULL);

	task_watchport_elem_clear(watchport_elem);
	refs = task_watchports_release(watchports);

	if (refs == 0) {
		task->watchports = NULL;
	}

	is_write_unlock(task->itk_space);

	ip_release(port);
	if (refs == 0) {
		task_watchports_deallocate(watchports);
	}
}

/*
 *	task_has_watchports:
 *		Return TRUE if task has watchport boosts.
 *
 *	Conditions:
 *		Nothing locked.
 */
boolean_t
task_has_watchports(task_t task)
{
	return task->watchports != NULL;
}



kern_return_t task_create_suid_cred(task_t task, suid_cred_path_t path, suid_cred_uid_t uid, suid_cred_t* sc_p) {
	// guest-reachable through MIG.
	// No setuid credentials here (guest setuid is emulated through the Uidgid RPC).
	if (task == TASK_NULL || task != current_task()) {
		return KERN_INVALID_ARGUMENT;
	}
	return KERN_NO_ACCESS;
};

kern_return_t task_dyld_process_info_notify_deregister(task_t task, mach_port_name_t rcv_name) {
	// guest-reachable through MIG.
	// Registration is refused (below), so nothing is ever registered.
	if (task == TASK_NULL) {
		return KERN_INVALID_TASK;
	}
	return KERN_INVALID_ARGUMENT;
};

kern_return_t task_dyld_process_info_notify_register(task_t task, ipc_port_t sright) {
	// guest-reachable through MIG.
	// dyld image notifications to another process are not implemented; on failure the MIG server destroys the
	// send right.
	if (task == TASK_NULL) {
		return KERN_INVALID_TASK;
	}
	if (!IP_VALID(sright)) {
		return KERN_INVALID_RIGHT;
	}
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t task_generate_corpse(task_t task, ipc_port_t* corpse_task_port) {
	// guest-reachable through MIG.
	// XNU answers this when corpses are disabled.
	return KERN_NOT_SUPPORTED;
};

kern_return_t task_get_assignment(task_t task, processor_set_t* pset) {
	// guest-reachable through MIG.
	// XNU: every task is in pset0.
	if (task == TASK_NULL) {
		return KERN_FAILURE;
	}
	*pset = &pset0;
	return KERN_SUCCESS;
};

kern_return_t task_get_state(task_t  task, int flavor, thread_state_t state, mach_msg_type_number_t* state_count) {
	// guest-reachable through MIG.
	// The state of a task holds only its debug registers, which are kept per thread here.
	return KERN_INVALID_ARGUMENT;
};

kern_return_t task_info(task_t xtask, task_flavor_t flavor, task_info_t task_info_out, mach_msg_type_number_t* task_info_count) {
	/* XNU xnu-12377.1.9 osfmk/kern/task.c:5403-5405 returns KERN_INVALID_ARGUMENT for TASK_NULL. */
	if (xtask == TASK_NULL || task_info_count == NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	dtape_task_t* task = dtape_task_for_xnu_task(xtask);
	if (task == NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	switch (flavor) {
		case TASK_BASIC_INFO_32:
		case TASK_BASIC_INFO_64:
		case MACH_TASK_BASIC_INFO: {
			uint64_t utimeus;
			uint64_t stimeus;
			dtape_memory_info_t mem_info;

			dtape_hooks->task_get_memory_info(task->context, &mem_info);

			// the times of ended threads: see TASK_THREAD_TIMES_INFO
			utimeus = 0;
			stimeus = 0;

			if (flavor == TASK_BASIC_INFO_32) {
				struct task_basic_info_32* info = (void*)task_info_out;

				if (*task_info_count < TASK_BASIC_INFO_32_COUNT) {
					return KERN_INVALID_ARGUMENT;
				}

				*task_info_count = TASK_BASIC_INFO_32_COUNT;

				info->suspend_count = task->xnu_task.user_stop_count;
				info->virtual_size = mem_info.virtual_size;
				info->resident_size = mem_info.resident_size;
				info->user_time.seconds = utimeus / USEC_PER_SEC;
				info->user_time.microseconds = utimeus % USEC_PER_SEC;
				info->system_time.seconds = stimeus / USEC_PER_SEC;
				info->system_time.microseconds = stimeus % USEC_PER_SEC;
				info->policy = 0;
			} else if (flavor == TASK_BASIC_INFO_64) {
				struct task_basic_info_64* info = (void*)task_info_out;

				if (*task_info_count < TASK_BASIC_INFO_64_COUNT) {
					return KERN_INVALID_ARGUMENT;
				}

				*task_info_count = TASK_BASIC_INFO_64_COUNT;

				info->suspend_count = task->xnu_task.user_stop_count;
				info->virtual_size = mem_info.virtual_size;
				info->resident_size = mem_info.resident_size;
				info->user_time.seconds = utimeus / USEC_PER_SEC;
				info->user_time.microseconds = utimeus % USEC_PER_SEC;
				info->system_time.seconds = stimeus / USEC_PER_SEC;
				info->system_time.microseconds = stimeus % USEC_PER_SEC;
				info->policy = 0;
			} else {
				struct mach_task_basic_info* info = (void*)task_info_out;

				if (*task_info_count < MACH_TASK_BASIC_INFO_COUNT) {
					return KERN_INVALID_ARGUMENT;
				}

				*task_info_count = MACH_TASK_BASIC_INFO_COUNT;

				info->suspend_count = task->xnu_task.user_stop_count;
				info->virtual_size = mem_info.virtual_size;
				info->resident_size = mem_info.resident_size;
				info->user_time.seconds = utimeus / USEC_PER_SEC;
				info->user_time.microseconds = utimeus % USEC_PER_SEC;
				info->system_time.seconds = stimeus / USEC_PER_SEC;
				info->system_time.microseconds = stimeus % USEC_PER_SEC;
				info->policy = 0;
			}

			return KERN_SUCCESS;
		};

		case TASK_THREAD_TIMES_INFO: {
			task_thread_times_info_data_t* info = (task_thread_times_info_data_t*)task_info_out;

			if (*task_info_count < TASK_THREAD_TIMES_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			*task_info_count = TASK_THREAD_TIMES_INFO_COUNT;

			// Linux adds the time of threads that have ended to this. XNU reports that part as the times in
			// TASK_BASIC_INFO, which are 0 here, so the sum of both, which programs use, is right.
			dtape_cpu_times_t times = {0};
			dtape_hooks->task_get_cpu_times(task->context, &times);
			uint64_t utimeus = times.user_us;
			uint64_t stimeus = times.system_us;

			info->user_time.seconds = utimeus / USEC_PER_SEC;
			info->user_time.microseconds = utimeus % USEC_PER_SEC;
			info->system_time.seconds = stimeus / USEC_PER_SEC;
			info->system_time.microseconds = stimeus % USEC_PER_SEC;

			return KERN_SUCCESS;
		};

		case TASK_DYLD_INFO: {
			task_dyld_info_t info = (task_dyld_info_t)task_info_out;

			/*
			* We added the format field to TASK_DYLD_INFO output.  For
			* temporary backward compatibility, accept the fact that
			* clients may ask for the old version - distinquished by the
			* size of the expected result structure.
			*/
#define TASK_LEGACY_DYLD_INFO_COUNT \
			offsetof(struct task_dyld_info, all_image_info_format)/sizeof(natural_t)

			if (*task_info_count < TASK_LEGACY_DYLD_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			// DARLING:
			// This call may block, waiting for Darling to provide this information
			// shortly after startup.

			dtape_log_debug("going to read dyld info for task %p (%d)", task, task->saved_pid);

			dtape_mutex_lock(&task->dyld_info_lock);

			while (task->dyld_info_addr == 0 && task->dyld_info_length == 0) {
				dtape_log_debug("going to wait for dyld info for task %p (%d)", task, task->saved_pid);
				dtape_condvar_wait(&task->dyld_info_condvar, &task->dyld_info_lock);
				dtape_log_debug("awoken from dyld info wait for task %p (%d)", task, task->saved_pid);
			}

			info->all_image_info_addr = task->dyld_info_addr;
			info->all_image_info_size = task->dyld_info_length;

			dtape_mutex_unlock(&task->dyld_info_lock);

			dtape_log_debug("got dyld info for task %p (%d): %llu bytes at %llx", task, task->saved_pid, info->all_image_info_addr, info->all_image_info_size);

			/* only set format on output for those expecting it */
			if (*task_info_count >= TASK_DYLD_INFO_COUNT) {
				info->all_image_info_format = task_has_64Bit_addr(xtask) ? TASK_DYLD_ALL_IMAGE_INFO_64 : TASK_DYLD_ALL_IMAGE_INFO_32 ;
				*task_info_count = TASK_DYLD_INFO_COUNT;
			} else {
				*task_info_count = TASK_LEGACY_DYLD_INFO_COUNT;
			}

			return KERN_SUCCESS;
		};

		case TASK_AUDIT_TOKEN: {
			audit_token_t   *audit_token_p;

			if (*task_info_count < TASK_AUDIT_TOKEN_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			audit_token_p = (audit_token_t *) task_info_out;
			task_lock(&task->xnu_task);
			*audit_token_p = task->xnu_task.audit_token;
			task_unlock(&task->xnu_task);
			*task_info_count = TASK_AUDIT_TOKEN_COUNT;

			return KERN_SUCCESS;
		};

		case TASK_VM_INFO: {
			task_vm_info_t info = (task_vm_info_t)task_info_out;
			mach_msg_type_number_t orig_info_count = *task_info_count;

			if (orig_info_count < TASK_VM_INFO_REV0_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			memset(info, 0, orig_info_count * sizeof(natural_t));

			dtape_memory_info_t meminfo;
			dtape_hooks->task_get_memory_info(task->context, &meminfo);

			info->page_size = meminfo.page_size;
			info->resident_size = meminfo.resident_size;
			info->resident_size_peak = meminfo.resident_peak;
			info->virtual_size = meminfo.virtual_size;
			info->internal = meminfo.internal_size;
			info->external = meminfo.external_size;
			info->compressed = meminfo.swapped_size;

			// TODO: fill in other stuff

			*task_info_count = TASK_VM_INFO_REV0_COUNT;

			if (orig_info_count >= TASK_VM_INFO_REV1_COUNT) {

				*task_info_count = TASK_VM_INFO_REV1_COUNT;

				// What Xcode and apps show as the memory use of a process: memory it would
				// not get back from a file, whether it is resident or compressed.
				info->phys_footprint = meminfo.internal_size + meminfo.swapped_size;

				if (orig_info_count >= TASK_VM_INFO_REV2_COUNT) {

					*task_info_count = TASK_VM_INFO_REV2_COUNT;

					if (orig_info_count >= TASK_VM_INFO_REV3_COUNT) {

						*task_info_count = TASK_VM_INFO_REV3_COUNT;

						if (orig_info_count >= TASK_VM_INFO_REV4_COUNT) {

							*task_info_count = TASK_VM_INFO_REV4_COUNT;

							if (orig_info_count >= TASK_VM_INFO_REV5_COUNT) {
								*task_info_count = TASK_VM_INFO_REV5_COUNT;
							}
						}
					}
				}
			}

			return KERN_SUCCESS;
		};

		case TASK_FLAGS_INFO: {
			task_flags_info_t info = (task_flags_info_t)task_info_out;
			mach_msg_type_number_t orig_info_count = *task_info_count;

			if (orig_info_count < TASK_FLAGS_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			info->flags = 0;

			if (task->architecture == dserver_rpc_architecture_x86_64 || task->architecture == dserver_rpc_architecture_arm64) {
				info->flags = TF_LP64 | TF_64B_DATA;
			}

			return KERN_SUCCESS;
		};

		default:
			// XNU answers this for an unknown flavor.
			dtape_stub_safe("unimplemented flavor");
			return KERN_INVALID_ARGUMENT;
	}
};

kern_return_t task_inspect(task_inspect_t task_insp, task_inspect_flavor_t flavor, task_inspect_info_t info_out, mach_msg_type_number_t* size_in_out) {
	dtape_stub_safe();
	return KERN_FAILURE;
};

bool task_is_driver(task_t task) {
	dtape_stub_safe();
	return false;
};

kern_return_t task_map_corpse_info(task_t task, task_t corpse_task, vm_address_t* kcd_addr_begin, uint32_t* kcd_size) {
	// guest-reachable through MIG.
	// There are no corpses (task_generate_corpse() fails), so corpse_task never is one.
	return KERN_INVALID_ARGUMENT;
};

kern_return_t task_map_corpse_info_64(task_t task, task_t corpse_task, mach_vm_address_t* kcd_addr_begin, mach_vm_size_t* kcd_size) {
	// guest-reachable through MIG.
	// There are no corpses (task_generate_corpse() fails), so corpse_task never is one.
	return KERN_INVALID_ARGUMENT;
};

void task_name_deallocate(task_name_t task_name) {
	return task_deallocate((task_t)task_name);
};

kern_return_t task_policy_get(task_t task, task_policy_flavor_t flavor, task_policy_t policy_info, mach_msg_type_number_t* count, boolean_t* get_default) {
 if (!task || !policy_info || !count || !get_default) return KERN_INVALID_ARGUMENT;
 if (flavor != TASK_CATEGORY_POLICY) return KERN_NOT_SUPPORTED;
 if (*count < TASK_CATEGORY_POLICY_COUNT) return KERN_INVALID_ARGUMENT;
 task_lock(task);
 if (!task->active) { task_unlock(task); return KERN_TERMINATED; }
 ((task_category_policy_t)policy_info)->role = *get_default ? TASK_UNSPECIFIED : task->requested_policy.trp_role;
 *count = TASK_CATEGORY_POLICY_COUNT;
 task_unlock(task);
 return KERN_SUCCESS;
};

void task_policy_get_deallocate(task_policy_get_t task_policy_get) {
 task_deallocate((task_t)task_policy_get);
};

kern_return_t task_policy_set(task_t task, task_policy_flavor_t flavor, task_policy_t policy_info, mach_msg_type_number_t count) {
	dtape_stub_safe();
	return KERN_SUCCESS;
};

void task_policy_set_deallocate(task_policy_set_t task_policy_set) {
	return task_deallocate((task_t)task_policy_set);
};

kern_return_t task_purgable_info(task_t task, task_purgable_info_t* stats) {
	// guest-reachable through MIG.
	// Nothing is purgeable here: every queue is empty (XNU fills them from vm_purgeable_stats()).
	if (task == TASK_NULL || stats == NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	memset(stats, 0, sizeof(*stats));
	return KERN_SUCCESS;
};

kern_return_t task_register_dyld_image_infos(task_t task, dyld_kernel_image_info_array_t infos_copy, mach_msg_type_number_t infos_len) {
	// guest-reachable through MIG.
	// XNU with kdebug tracing off: the out-of-line copy is consumed and dropped.
	if (!infos_copy) {
		return KERN_INVALID_ADDRESS;
	}
	vm_map_copy_discard((vm_map_copy_t)infos_copy);
	return KERN_SUCCESS;
};

kern_return_t task_register_dyld_shared_cache_image_info(task_t task, dyld_kernel_image_info_t cache_img, boolean_t no_cache, boolean_t private_cache) {
	// guest-reachable through MIG.
	// XNU only traces it (kdebug).
	if (task == TASK_NULL || task != current_task()) {
		return KERN_INVALID_TASK;
	}
	return KERN_SUCCESS;
};

kern_return_t task_restartable_ranges_register(task_t task, task_restartable_range_t* ranges, mach_msg_type_number_t count) {
	// guest-reachable through MIG.
	// Accepted (with XNU's checks) but not enforced; a thread interrupted
	// inside a range is not sent to its recovery address. Same as before for every caller that got this far.
	if (task != current_task()) {
		return KERN_FAILURE;
	}
	if (count == 0) {
		return KERN_INVALID_ARGUMENT;
	}
	for (mach_msg_type_number_t i = 0; i < count; i++) {
		if (ranges[i].length > TASK_RESTARTABLE_OFFSET_MAX || ranges[i].recovery_offs > TASK_RESTARTABLE_OFFSET_MAX || ranges[i].flags) {
			return KERN_INVALID_ARGUMENT;
		}
		if (ranges[i].location + ranges[i].length < ranges[i].location) {
			return KERN_INVALID_ARGUMENT;
		}
	}
	dtape_stub_safe("not enforced");
	return KERN_SUCCESS;
};

kern_return_t task_restartable_ranges_synchronize(task_t task) {
	// guest-reachable through MIG.
	// See task_restartable_ranges_register.
	if (task != current_task()) {
		return KERN_FAILURE;
	}
	return KERN_SUCCESS;
};

kern_return_t task_set_exc_guard_behavior(task_t task, task_exc_guard_behavior_t behavior) {
	if (task == TASK_NULL) {
		return KERN_INVALID_TASK;
	}
	if (behavior & ~TASK_EXC_GUARD_ALL) {
		return KERN_INVALID_VALUE;
	}
	task->task_exc_guard = behavior;
	return KERN_SUCCESS;
};

kern_return_t task_set_info(task_t task, task_flavor_t flavor, task_info_t task_info_in, mach_msg_type_number_t task_info_count) {
	// guest-reachable through MIG.
	// XNU: no flavor is settable (TASK_TRACE_MEMORY_INFO is KERN_NOT_SUPPORTED with CONFIG_ATM).
	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	return flavor == TASK_TRACE_MEMORY_INFO ? KERN_NOT_SUPPORTED : KERN_INVALID_ARGUMENT;
};

kern_return_t task_set_phys_footprint_limit(task_t task, int new_limit_mb, int* old_limit_mb) {
	// memorystatus is not implemented here, so mirror XNU's !CONFIG_MEMORYSTATUS stub (xnu task.c:6949-6957)
	return KERN_FAILURE;
};

kern_return_t task_set_state(task_t task, int flavor, thread_state_t state, mach_msg_type_number_t state_count) {
	// guest-reachable through MIG.
	// The state of a task holds only its debug registers, which are kept per thread here.
	return KERN_INVALID_ARGUMENT;
};

void task_suspension_token_deallocate(task_suspension_token_t token) {
	//; task_resume2() (and the task_suspend2 MIG routine) reached it. As XNU: these are task references.
	task_deallocate((task_t)token);
};

kern_return_t task_terminate(task_t task) {
	// guest-reachable through MIG.
	// XNU refuses BSD tasks (all of them here); a process is ended with kill().
	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	return KERN_FAILURE;
};

kern_return_t task_unregister_dyld_image_infos(task_t task, dyld_kernel_image_info_array_t infos_copy, mach_msg_type_number_t infos_len) {
	// guest-reachable through MIG.
	// XNU with kdebug tracing off: the out-of-line copy is consumed and dropped.
	if (!infos_copy) {
		return KERN_INVALID_ADDRESS;
	}
	vm_map_copy_discard((vm_map_copy_t)infos_copy);
	return KERN_SUCCESS;
};

static kern_return_t task_for_pid_internal(mach_port_name_t target_tport, int pid, uintptr_t t, mach_task_flavor_t flavor) {
	kern_return_t kr = KERN_FAILURE;
	task_t receiving_task = TASK_NULL;
	dtape_task_t* looked_up_task = NULL;
	ipc_port_t right = IPC_PORT_NULL;
	mach_port_name_t out_name = MACH_PORT_NULL;

	receiving_task = port_name_to_task(target_tport);
	if (receiving_task == TASK_NULL) {
		goto out;
	}

	looked_up_task = dtape_hooks->task_lookup(pid, true, true);
	if (!looked_up_task) {
		goto out;
	}

	if (flavor == TASK_FLAVOR_NAME || flavor == TASK_FLAVOR_READ || flavor == TASK_FLAVOR_INSPECT) {
		/* XNU kern_proc.c:5896-5914. A Sandbox preflight is not target
		 * authorization. Use the actual live caller/target credentials.
		 * No entitlement backend grants the optional entitlement exception. */
		struct xsim_credentials caller_credentials, target_credentials;
		dtape_task_t* caller = dtape_task_for_xnu_task(current_task());
		if (dtape_task_credential_snapshot(caller, &caller_credentials) ||
		    dtape_task_credential_snapshot(looked_up_task, &target_credentials)) {
			goto out;
		}
		if (looked_up_task != caller &&
		    caller_credentials.uid[XSIM_EFFECTIVE_ID] != 0 &&
		    (caller_credentials.uid[XSIM_EFFECTIVE_ID] != target_credentials.uid[XSIM_EFFECTIVE_ID] ||
		     caller_credentials.uid[XSIM_REAL_ID] != target_credentials.uid[XSIM_REAL_ID])) {
			goto out;
		}
	}

	switch (flavor) {
	case TASK_FLAVOR_NAME:
		right = convert_task_name_to_port(&looked_up_task->xnu_task);
		break;
	case TASK_FLAVOR_READ:
		right = convert_task_read_to_port(&looked_up_task->xnu_task);
		break;
	case TASK_FLAVOR_INSPECT:
		right = convert_task_inspect_to_port(&looked_up_task->xnu_task);
		break;
	default:
		if (&looked_up_task->xnu_task == current_task()) {
			right = convert_task_to_port_pinned(&looked_up_task->xnu_task);
		} else {
			right = convert_task_to_port(&looked_up_task->xnu_task);
		}
		break;
	}

	// consumed by convert_task{,_name,_read,_inspect}_to_port{,_pinned}
	looked_up_task = NULL;

	if (right == IPC_PORT_NULL) {
		goto out;
	}

	out_name = ipc_port_copyout_send(right, receiving_task->itk_space);

	// consumed by ipc_port_copyout_send
	right = IPC_PORT_NULL;

	if (!MACH_PORT_VALID(out_name)) {
		goto out;
	}

	if (copyout(&out_name, t, sizeof(out_name))) {
		goto out;
	}

	// consumed by copyout
	out_name = MACH_PORT_NULL;

	kr = KERN_SUCCESS;

out:
	if (MACH_PORT_VALID(out_name)) {
		mach_port_deallocate(receiving_task->itk_space, out_name);
	}
	if (right != IPC_PORT_NULL) {
		ipc_port_release_send(right);
	}
	if (looked_up_task) {
		dtape_task_release(looked_up_task);
	}
	if (receiving_task != TASK_NULL) {
		task_deallocate(receiving_task);
	}
	return kr;
};

kern_return_t task_for_pid(struct task_for_pid_args* args) {
	return task_for_pid_internal(args->target_tport, args->pid, args->t, TASK_FLAVOR_CONTROL);
};

kern_return_t task_name_for_pid(struct task_name_for_pid_args* args) {
	return task_for_pid_internal(args->target_tport, args->pid, args->t, TASK_FLAVOR_NAME);
};

int dtape_task_read_for_pid(uint32_t target_tport, int32_t pid, uint64_t t) {
	return task_for_pid_internal(target_tport, pid, t, TASK_FLAVOR_READ);
};

int dtape_task_inspect_for_pid(uint32_t target_tport, int32_t pid, uint64_t t) {
	return task_for_pid_internal(target_tport, pid, t, TASK_FLAVOR_INSPECT);
};

kern_return_t pid_for_task(struct pid_for_task_args* args) {
	kern_return_t kr = KERN_FAILURE;
	task_t converted_task = TASK_NULL;
	int pid = -1;

	converted_task = port_name_to_task_name(args->t);
	if (converted_task == TASK_NULL) {
		goto out;
	}

	pid = task_pid(converted_task);

	if (pid < 0) {
		goto out;
	}

	if (copyout(&pid, args->pid, sizeof(pid))) {
		goto out;
	}

	kr = KERN_SUCCESS;

out:
	if (converted_task != TASK_NULL) {
		task_deallocate(converted_task);
	}
	return kr;
};

boolean_t task_is_exec_copy(task_t task) {
	dtape_stub_safe();
	return FALSE;
};

void task_wait_locked(task_t task, boolean_t until_not_runnable) {
	// this was stubbed in the LKM, so it should be safe to stub here
	dtape_stub_safe();
};

//
// for task_ident.c
//

proc_t proc_find_ident(struct proc_ident const *i) {
	dtape_task_t* task = dtape_hooks->task_lookup_eternal(i->eid, true);
	return task ? task->bsd_proc : NULL;
};

int proc_rele(proc_t p) {
	dtape_task_release(dtape_task_for_proc(p));
	return 0;
};

task_t proc_task(proc_t p) {
	return &dtape_task_for_proc(p)->xnu_task;
};

struct proc_ident proc_ident(proc_t p) {
	return dtape_task_for_proc(p)->p_ident;
};

//
// end for task_ident.c
//

// <copied from="xnu://7195.141.2/osfmk/kern/task_policy.c">

/*
 * Check if this task should donate importance.
 *
 * May be called without taking the task lock. In that case, donor status can change
 * so you must check only once for each donation event.
 */
boolean_t
task_is_importance_donor(task_t task)
{
	if (task->task_imp_base == IIT_NULL) {
		return FALSE;
	}
	return ipc_importance_task_is_donor(task->task_imp_base);
}

/*
 *      task_policy
 *
 *	Set scheduling policy and parameters, both base and limit, for
 *	the given task. Policy must be a policy which is enabled for the
 *	processor set. Change contained threads if requested.
 */
kern_return_t
task_policy(
	__unused task_t                 task,
	__unused policy_t                       policy_id,
	__unused policy_base_t          base,
	__unused mach_msg_type_number_t count,
	__unused boolean_t                      set_limit,
	__unused boolean_t                      change)
{
	return KERN_FAILURE;
}

/*
 * Query the status of the task's donor mark.
 */
boolean_t
task_is_marked_importance_donor(task_t task)
{
	if (task->task_imp_base == IIT_NULL) {
		return FALSE;
	}
	return ipc_importance_task_is_marked_donor(task->task_imp_base);
}

/*
 * Query the status of the task's live donor and donor mark.
 */
boolean_t
task_is_marked_live_importance_donor(task_t task)
{
	if (task->task_imp_base == IIT_NULL) {
		return FALSE;
	}
	return ipc_importance_task_is_marked_live_donor(task->task_imp_base);
}

/*
 * Query the task's receiver mark.
 */
boolean_t
task_is_marked_importance_receiver(task_t task)
{
	if (task->task_imp_base == IIT_NULL) {
		return FALSE;
	}
	return ipc_importance_task_is_marked_receiver(task->task_imp_base);
}

/*
 * This routine may be called without holding task lock
 * since the value of de-nap receiver can never be unset.
 */
boolean_t
task_is_importance_denap_receiver(task_t task)
{
	if (task->task_imp_base == IIT_NULL) {
		return FALSE;
	}
	return ipc_importance_task_is_denap_receiver(task->task_imp_base);
}

/*
 * Query the task's de-nap receiver mark.
 */
boolean_t
task_is_marked_importance_denap_receiver(task_t task)
{
	if (task->task_imp_base == IIT_NULL) {
		return FALSE;
	}
	return ipc_importance_task_is_marked_denap_receiver(task->task_imp_base);
}

void
task_importance_init_from_parent(task_t new_task, task_t parent_task)
{
#if IMPORTANCE_INHERITANCE
	ipc_importance_task_t new_task_imp = IIT_NULL;

	new_task->task_imp_base = NULL;
	if (!parent_task) {
		return;
	}

	if (task_is_marked_importance_donor(parent_task)) {
		new_task_imp = ipc_importance_for_task(new_task, FALSE);
		assert(IIT_NULL != new_task_imp);
		ipc_importance_task_mark_donor(new_task_imp, TRUE);
	}
	if (task_is_marked_live_importance_donor(parent_task)) {
		if (IIT_NULL == new_task_imp) {
			new_task_imp = ipc_importance_for_task(new_task, FALSE);
		}
		assert(IIT_NULL != new_task_imp);
		ipc_importance_task_mark_live_donor(new_task_imp, TRUE);
	}
	/* Do not inherit 'receiver' on fork, vfexec or true spawn */
	if (task_is_exec_copy(new_task) &&
	    task_is_marked_importance_receiver(parent_task)) {
		if (IIT_NULL == new_task_imp) {
			new_task_imp = ipc_importance_for_task(new_task, FALSE);
		}
		assert(IIT_NULL != new_task_imp);
		ipc_importance_task_mark_receiver(new_task_imp, TRUE);
	}
	if (task_is_marked_importance_denap_receiver(parent_task)) {
		if (IIT_NULL == new_task_imp) {
			new_task_imp = ipc_importance_for_task(new_task, FALSE);
		}
		assert(IIT_NULL != new_task_imp);
		ipc_importance_task_mark_denap_receiver(new_task_imp, TRUE);
	}
	if (IIT_NULL != new_task_imp) {
		assert(new_task->task_imp_base == new_task_imp);
		ipc_importance_task_release(new_task_imp);
	}
#endif /* IMPORTANCE_INHERITANCE */
}

// </copied>

// <copied from="xnu://7195.141.2/osfmk/kern/task.c">

boolean_t
task_get_filter_msg_flag(
	task_t task)
{
	uint32_t flags = 0;

	if (!task) {
		return false;
	}

	flags = os_atomic_load(&task->t_flags, relaxed);
	return (flags & TF_FILTER_MSG) ? TRUE : FALSE;
}

/*
 *	task_assign:
 *
 *	Change the assigned processor set for the task
 */
kern_return_t
task_assign(
	__unused task_t         task,
	__unused processor_set_t        new_pset,
	__unused boolean_t      assign_threads)
{
	return KERN_FAILURE;
}

/*
 *	task_assign_default:
 *
 *	Version of task_assign to assign to default processor set.
 */
kern_return_t
task_assign_default(
	task_t          task,
	boolean_t       assign_threads)
{
	return task_assign(task, &pset0, assign_threads);
}

kern_return_t
task_create(
	task_t                          parent_task,
	__unused ledger_port_array_t    ledger_ports,
	__unused mach_msg_type_number_t num_ledger_ports,
	__unused boolean_t              inherit_memory,
	__unused task_t                 *child_task)    /* OUT */
{
	if (parent_task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	/*
	 * No longer supported: too many calls assume that a task has a valid
	 * process attached.
	 */
	return KERN_FAILURE;
}

kern_return_t
task_get_dyld_image_infos(__unused task_t task,
    __unused dyld_kernel_image_info_array_t * dyld_images,
    __unused mach_msg_type_number_t * dyld_imagesCnt)
{
	return KERN_NOT_SUPPORTED;
}

kern_return_t
task_get_exc_guard_behavior(
	task_t task,
	task_exc_guard_behavior_t *behaviorp)
{
	if (task == TASK_NULL) {
		return KERN_INVALID_TASK;
	}
	*behaviorp = task->task_exc_guard;
	return KERN_SUCCESS;
}

/* Placeholders for the task set/get voucher interfaces */
kern_return_t
task_get_mach_voucher(
	task_t                  task,
	mach_voucher_selector_t __unused which,
	ipc_voucher_t           *voucher)
{
	if (TASK_NULL == task) {
		return KERN_INVALID_TASK;
	}

	*voucher = NULL;
	return KERN_SUCCESS;
}

kern_return_t
task_set_mach_voucher(
	task_t                  task,
	ipc_voucher_t           __unused voucher)
{
	if (TASK_NULL == task) {
		return KERN_INVALID_TASK;
	}

	return KERN_SUCCESS;
}

kern_return_t
task_swap_mach_voucher(
	__unused task_t         task,
	__unused ipc_voucher_t  new_voucher,
	ipc_voucher_t          *in_out_old_voucher)
{
	/*
	 * Currently this function is only called from a MIG generated
	 * routine which doesn't release the reference on the voucher
	 * addressed by in_out_old_voucher. To avoid leaking this reference,
	 * a call to release it has been added here.
	 */
	ipc_voucher_release(*in_out_old_voucher);
	return KERN_NOT_SUPPORTED;
}

/*
 *	task_inspect_deallocate:
 *
 *	Drop a task inspection reference.
 */
void
task_inspect_deallocate(
	task_inspect_t          task_inspect)
{
	return task_deallocate((task_t)task_inspect);
}

kern_return_t
task_register_dyld_set_dyld_state(__unused task_t task,
    __unused uint8_t dyld_state)
{
	return KERN_NOT_SUPPORTED;
}

kern_return_t
task_register_dyld_get_process_state(__unused task_t task,
    __unused dyld_kernel_process_info_t * dyld_process_state)
{
	return KERN_NOT_SUPPORTED;
}

/*
 *	task_set_policy
 *
 *	Set scheduling policy and parameters, both base and limit, for
 *	the given task. Policy can be any policy implemented by the
 *	processor set, whether enabled or not. Change contained threads
 *	if requested.
 */
kern_return_t
task_set_policy(
	__unused task_t                 task,
	__unused processor_set_t                pset,
	__unused policy_t                       policy_id,
	__unused policy_base_t          base,
	__unused mach_msg_type_number_t base_count,
	__unused policy_limit_t         limit,
	__unused mach_msg_type_number_t limit_count,
	__unused boolean_t                      change)
{
	return KERN_FAILURE;
}

kern_return_t
task_set_ras_pc(
	__unused task_t task,
	__unused vm_offset_t    pc,
	__unused vm_offset_t    endpc)
{
	return KERN_FAILURE;
}

/*
 * This routine finds a thread in a task by its unique id
 * Returns a referenced thread or THREAD_NULL if the thread was not found
 *
 * TODO: This is super inefficient - it's an O(threads in task) list walk!
 *       We should make a tid hash, or transition all tid clients to thread ports
 *
 * Precondition: No locks held (will take task lock)
 */
thread_t
task_findtid(task_t task, uint64_t tid)
{
	thread_t self           = current_thread();
	thread_t found_thread   = THREAD_NULL;
	thread_t iter_thread    = THREAD_NULL;

	/* Short-circuit the lookup if we're looking up ourselves */
	if (tid == self->thread_id || tid == TID_NULL) {
		assert(self->task == task);

		thread_reference(self);

		return self;
	}

	task_lock(task);

	queue_iterate(&task->threads, iter_thread, thread_t, task_threads) {
		if (iter_thread->thread_id == tid) {
			found_thread = iter_thread;
			thread_reference(found_thread);
			break;
		}
	}

	task_unlock(task);

	return found_thread;
}

/*
 * task_info_from_user
 *
 * When calling task_info from user space,
 * this function will be executed as mig server side
 * instead of calling directly into task_info.
 * This gives the possibility to perform more security
 * checks on task_port.
 *
 * In the case of TASK_DYLD_INFO, we require the more
 * privileged task_read_port not the less-privileged task_name_port.
 *
 */
kern_return_t
task_info_from_user(
	mach_port_t             task_port,
	task_flavor_t           flavor,
	task_info_t             task_info_out,
	mach_msg_type_number_t  *task_info_count)
{
	task_t task;
	kern_return_t ret;

	if (flavor == TASK_DYLD_INFO) {
		task = convert_port_to_task_read(task_port);
	} else {
		task = convert_port_to_task_name(task_port);
	}

	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	ret = task_info(task, flavor, task_info_out, task_info_count);

	task_deallocate(task);

	return ret;
}

static kern_return_t
task_threads_internal(
	task_t                      task,
	thread_act_array_t         *threads_out,
	mach_msg_type_number_t     *count,
	mach_thread_flavor_t        flavor)
{
	mach_msg_type_number_t  actual;
	thread_t                                *thread_list;
	thread_t                                thread;
	vm_size_t                               size, size_needed;
	void                                    *addr;
	unsigned int                    i, j;

	size = 0; addr = NULL;

	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	assert(flavor <= THREAD_FLAVOR_INSPECT);

	for (;;) {
		task_lock(task);
		if (!task->active) {
			task_unlock(task);

			if (size != 0) {
				kfree(addr, size);
			}

			return KERN_FAILURE;
		}

		actual = task->thread_count;

		/* do we have the memory we need? */
		size_needed = actual * sizeof(mach_port_t);
		if (size_needed <= size) {
			break;
		}

		/* unlock the task and allocate more memory */
		task_unlock(task);

		if (size != 0) {
			kfree(addr, size);
		}

		assert(size_needed > 0);
		size = size_needed;

		addr = kalloc(size);
		if (addr == 0) {
			return KERN_RESOURCE_SHORTAGE;
		}
	}

	/* OK, have memory and the task is locked & active */
	thread_list = (thread_t *)addr;

	i = j = 0;

	for (thread = (thread_t)queue_first(&task->threads); i < actual;
	    ++i, thread = (thread_t)queue_next(&thread->task_threads)) {
		thread_reference_internal(thread);
		thread_list[j++] = thread;
	}

	assert(queue_end(&task->threads, (queue_entry_t)thread));

	actual = j;
	size_needed = actual * sizeof(mach_port_t);

	/* can unlock task now that we've got the thread refs */
	task_unlock(task);

	if (actual == 0) {
		/* no threads, so return null pointer and deallocate memory */

		*threads_out = NULL;
		*count = 0;

		if (size != 0) {
			kfree(addr, size);
		}
	} else {
		/* if we allocated too much, must copy */

		if (size_needed < size) {
			void *newaddr;

			newaddr = kalloc(size_needed);
			if (newaddr == 0) {
				for (i = 0; i < actual; ++i) {
					thread_deallocate(thread_list[i]);
				}
				kfree(addr, size);
				return KERN_RESOURCE_SHORTAGE;
			}

			bcopy(addr, newaddr, size_needed);
			kfree(addr, size);
			thread_list = (thread_t *)newaddr;
		}

		*threads_out = thread_list;
		*count = actual;

		/* do the conversion that Mig should handle */

		switch (flavor) {
		case THREAD_FLAVOR_CONTROL:
			if (task == current_task()) {
				for (i = 0; i < actual; ++i) {
					((ipc_port_t *) thread_list)[i] = convert_thread_to_port_pinned(thread_list[i]);
				}
			} else {
				for (i = 0; i < actual; ++i) {
					((ipc_port_t *) thread_list)[i] = convert_thread_to_port(thread_list[i]);
				}
			}
			break;
		case THREAD_FLAVOR_READ:
			for (i = 0; i < actual; ++i) {
				((ipc_port_t *) thread_list)[i] = convert_thread_read_to_port(thread_list[i]);
			}
			break;
		case THREAD_FLAVOR_INSPECT:
			for (i = 0; i < actual; ++i) {
				((ipc_port_t *) thread_list)[i] = convert_thread_inspect_to_port(thread_list[i]);
			}
			break;
		}
	}

	return KERN_SUCCESS;
}

kern_return_t
task_threads_from_user(
	mach_port_t                 port,
	thread_act_array_t         *threads_out,
	mach_msg_type_number_t     *count)
{
	ipc_kobject_type_t kotype;
	kern_return_t kr;

	task_t task = convert_port_to_task_check_type(port, &kotype, TASK_FLAVOR_INSPECT, FALSE);

	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	switch (kotype) {
	case IKOT_TASK_CONTROL:
		kr = task_threads_internal(task, threads_out, count, THREAD_FLAVOR_CONTROL);
		break;
	case IKOT_TASK_READ:
		kr = task_threads_internal(task, threads_out, count, THREAD_FLAVOR_READ);
		break;
	case IKOT_TASK_INSPECT:
		kr = task_threads_internal(task, threads_out, count, THREAD_FLAVOR_INSPECT);
		break;
	default:
		panic("strange kobject type");
		break;
	}

	task_deallocate(task);
	return kr;
}

/*
 *	task_release_locked:
 *
 *	Release a kernel hold on a task.
 *
 *      CONDITIONS: the task is locked and active
 */
void
task_release_locked(
	task_t          task)
{
	thread_t        thread;

	assert(task->active);
	assert(task->suspend_count > 0);

	if (--task->suspend_count > 0) {
		return;
	}

#ifndef __DARLING__
	if (task->bsd_info) {
		workq_proc_resumed(task->bsd_info);
	}
#endif // __DARLING__

	queue_iterate(&task->threads, thread, thread_t, task_threads) {
		thread_mtx_lock(thread);
		thread_release(thread);
		thread_mtx_unlock(thread);
	}
}

/*
 *	task_hold_locked:
 *
 *	Suspend execution of the specified task.
 *	This is a recursive-style suspension of the task, a count of
 *	suspends is maintained.
 *
 *	CONDITIONS: the task is locked and active.
 */
void
task_hold_locked(
	task_t          task)
{
	thread_t        thread;

	assert(task->active);

	if (task->suspend_count++ > 0) {
		return;
	}

#ifndef __DARLING__
	if (task->bsd_info) {
		workq_proc_suspended(task->bsd_info);
	}
#endif // __DARLING__

	/*
	 *	Iterate through all the threads and hold them.
	 */
	queue_iterate(&task->threads, thread, thread_t, task_threads) {
		thread_mtx_lock(thread);
		thread_hold(thread);
		thread_mtx_unlock(thread);
	}
}

#define TASK_HOLD_NORMAL        0
#define TASK_HOLD_PIDSUSPEND    1
#define TASK_HOLD_LEGACY        2
#define TASK_HOLD_LEGACY_ALL    3

static kern_return_t
place_task_hold(
	task_t task,
	int mode)
{
	if (!task->active && !task_is_a_corpse(task)) {
		return KERN_FAILURE;
	}

	/* Return success for corpse task */
	if (task_is_a_corpse(task)) {
		return KERN_SUCCESS;
	}

	KDBG_RELEASE(MACHDBG_CODE(DBG_MACH_IPC, MACH_TASK_SUSPEND),
	    task_pid(task),
	    task->thread_count > 0 ?((thread_t)queue_first(&task->threads))->thread_id : 0,
	    task->user_stop_count, task->user_stop_count + 1);

#if MACH_ASSERT
	current_task()->suspends_outstanding++;
#endif

	if (mode == TASK_HOLD_LEGACY) {
		task->legacy_stop_count++;
	}

	if (task->user_stop_count++ > 0) {
		/*
		 *	If the stop count was positive, the task is
		 *	already stopped and we can exit.
		 */
		return KERN_SUCCESS;
	}

	/*
	 * Put a kernel-level hold on the threads in the task (all
	 * user-level task suspensions added together represent a
	 * single kernel-level hold).  We then wait for the threads
	 * to stop executing user code.
	 */
	task_hold_locked(task);
	task_wait_locked(task, FALSE);

	return KERN_SUCCESS;
}

static kern_return_t
release_task_hold(
	task_t          task,
	int                     mode)
{
	boolean_t release = FALSE;

	if (!task->active && !task_is_a_corpse(task)) {
		return KERN_FAILURE;
	}

	/* Return success for corpse task */
	if (task_is_a_corpse(task)) {
		return KERN_SUCCESS;
	}

	if (mode == TASK_HOLD_PIDSUSPEND) {
		if (task->pidsuspended == FALSE) {
			return KERN_FAILURE;
		}
		task->pidsuspended = FALSE;
	}

	if (task->user_stop_count > (task->pidsuspended ? 1 : 0)) {
		KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
		    MACHDBG_CODE(DBG_MACH_IPC, MACH_TASK_RESUME) | DBG_FUNC_NONE,
		    task_pid(task), ((thread_t)queue_first(&task->threads))->thread_id,
		    task->user_stop_count, mode, task->legacy_stop_count);

#if MACH_ASSERT
		/*
		 * This is obviously not robust; if we suspend one task and then resume a different one,
		 * we'll fly under the radar. This is only meant to catch the common case of a crashed
		 * or buggy suspender.
		 */
		current_task()->suspends_outstanding--;
#endif

		if (mode == TASK_HOLD_LEGACY_ALL) {
			if (task->legacy_stop_count >= task->user_stop_count) {
				task->user_stop_count = 0;
				release = TRUE;
			} else {
				task->user_stop_count -= task->legacy_stop_count;
			}
			task->legacy_stop_count = 0;
		} else {
			if (mode == TASK_HOLD_LEGACY && task->legacy_stop_count > 0) {
				task->legacy_stop_count--;
			}
			if (--task->user_stop_count == 0) {
				release = TRUE;
			}
		}
	} else {
		return KERN_FAILURE;
	}

	/*
	 *	Release the task if necessary.
	 */
	if (release) {
		task_release_locked(task);
	}

	return KERN_SUCCESS;
}

/*
 *	task_suspend:
 *
 *	Implement an (old-fashioned) user-level suspension on a task.
 *
 *	Because the user isn't expecting to have to manage a suspension
 *	token, we'll track it for him in the kernel in the form of a naked
 *	send right to the task's resume port.  All such send rights
 *	account for a single suspension against the task (unlike task_suspend2()
 *	where each caller gets a unique suspension count represented by a
 *	unique send-once right).
 *
 * Conditions:
 *      The caller holds a reference to the task
 */
kern_return_t
task_suspend(
	task_t          task)
{
	kern_return_t                   kr;
	mach_port_t                     port;
	mach_port_name_t                name;

	if (task == TASK_NULL || task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	task_lock(task);

	/*
	 * place a legacy hold on the task.
	 */
	kr = place_task_hold(task, TASK_HOLD_LEGACY);
	if (kr != KERN_SUCCESS) {
		task_unlock(task);
		return kr;
	}

	/*
	 * Claim a send right on the task resume port, and request a no-senders
	 * notification on that port (if none outstanding).
	 */
	(void)ipc_kobject_make_send_lazy_alloc_port((ipc_port_t *) &task->itk_resume,
	    (ipc_kobject_t)task, IKOT_TASK_RESUME, IPC_KOBJECT_ALLOC_NONE, true,
	    OS_PTRAUTH_DISCRIMINATOR("task.itk_resume"));
	port = task->itk_resume;
	task_unlock(task);

	/*
	 * Copyout the send right into the calling task's IPC space.  It won't know it is there,
	 * but we'll look it up when calling a traditional resume.  Any IPC operations that
	 * deallocate the send right will auto-release the suspension.
	 */
	if (IP_VALID(port)) {
		kr = ipc_object_copyout(current_space(), ip_to_object(port),
		    MACH_MSG_TYPE_MOVE_SEND, IPC_OBJECT_COPYOUT_FLAGS_NONE,
		    NULL, NULL, &name);
	} else {
		kr = KERN_SUCCESS;
	}
	if (kr != KERN_SUCCESS) {
#ifndef __DARLING__
		printf("warning: %s(%d) failed to copyout suspension "
		    "token for pid %d with error: %d\n",
		    proc_name_address(current_task()->bsd_info),
		    proc_pid(current_task()->bsd_info),
		    task_pid(task), kr);
#endif // __DARLING__
	}

	return kr;
}

/*
 *	task_resume:
 *		Release a user hold on a task.
 *
 * Conditions:
 *		The caller holds a reference to the task
 */
kern_return_t
task_resume(
	task_t  task)
{
	kern_return_t    kr;
	mach_port_name_t resume_port_name;
	ipc_entry_t              resume_port_entry;
	ipc_space_t              space = current_task()->itk_space;

	if (task == TASK_NULL || task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	/* release a legacy task hold */
	task_lock(task);
	kr = release_task_hold(task, TASK_HOLD_LEGACY);
	task_unlock(task);

	is_write_lock(space);
	if (is_active(space) && IP_VALID(task->itk_resume) &&
	    ipc_hash_lookup(space, ip_to_object(task->itk_resume), &resume_port_name, &resume_port_entry) == TRUE) {
		/*
		 * We found a suspension token in the caller's IPC space. Release a send right to indicate that
		 * we are holding one less legacy hold on the task from this caller.  If the release failed,
		 * go ahead and drop all the rights, as someone either already released our holds or the task
		 * is gone.
		 */
		if (kr == KERN_SUCCESS) {
			ipc_right_dealloc(space, resume_port_name, resume_port_entry);
		} else {
			ipc_right_destroy(space, resume_port_name, resume_port_entry, FALSE, 0);
		}
		/* space unlocked */
	} else {
		is_write_unlock(space);
		if (kr == KERN_SUCCESS) {
#ifndef __DARLING__
			printf("warning: %s(%d) performed out-of-band resume on pid %d\n",
			    proc_name_address(current_task()->bsd_info), proc_pid(current_task()->bsd_info),
			    task_pid(task));
#endif // __DARLING__
		}
	}

	return kr;
}

/*
 * Suspend the target task.
 * Making/holding a token/reference/port is the callers responsibility.
 */
kern_return_t
task_suspend_internal(task_t task)
{
	kern_return_t    kr;

	if (task == TASK_NULL || task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	task_lock(task);
	kr = place_task_hold(task, TASK_HOLD_NORMAL);
	task_unlock(task);
	return kr;
}

/*
 * Suspend the target task, and return a suspension token. The token
 * represents a reference on the suspended task.
 */
kern_return_t
task_suspend2(
	task_t                  task,
	task_suspension_token_t *suspend_token)
{
	kern_return_t    kr;

	kr = task_suspend_internal(task);
	if (kr != KERN_SUCCESS) {
		*suspend_token = TASK_NULL;
		return kr;
	}

	/*
	 * Take a reference on the target task and return that to the caller
	 * as a "suspension token," which can be converted into an SO right to
	 * the now-suspended task's resume port.
	 */
	task_reference_internal(task);
	*suspend_token = task;

	return KERN_SUCCESS;
}

/*
 * Resume the task
 * (reference/token/port management is caller's responsibility).
 */
kern_return_t
task_resume_internal(
	task_suspension_token_t         task)
{
	kern_return_t kr;

	if (task == TASK_NULL || task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	task_lock(task);
	kr = release_task_hold(task, TASK_HOLD_NORMAL);
	task_unlock(task);
	return kr;
}

/*
 * Resume the task using a suspension token. Consumes the token's ref.
 */
kern_return_t
task_resume2(
	task_suspension_token_t         task)
{
	kern_return_t kr;

	kr = task_resume_internal(task);
	task_suspension_token_deallocate(task);

	return kr;
}

static kern_return_t
task_pidsuspend_locked(task_t task)
{
	kern_return_t kr;

	if (task->pidsuspended) {
		kr = KERN_FAILURE;
		goto out;
	}

	task->pidsuspended = TRUE;

	kr = place_task_hold(task, TASK_HOLD_PIDSUSPEND);
	if (kr != KERN_SUCCESS) {
		task->pidsuspended = FALSE;
	}
out:
	return kr;
}


/*
 *	task_pidsuspend:
 *
 *	Suspends a task by placing a hold on its threads.
 *
 * Conditions:
 *      The caller holds a reference to the task
 */
kern_return_t
task_pidsuspend(
	task_t          task)
{
	kern_return_t    kr;

	if (task == TASK_NULL || task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	task_lock(task);

	kr = task_pidsuspend_locked(task);

	task_unlock(task);

#ifndef __DARLING__
	if ((KERN_SUCCESS == kr) && task->message_app_suspended) {
		iokit_task_app_suspended_changed(task);
	}
#endif // __DARLING__

	return kr;
}

/*
 *	task_pidresume:
 *		Resumes a previously suspended task.
 *
 * Conditions:
 *		The caller holds a reference to the task
 */
kern_return_t
task_pidresume(
	task_t  task)
{
	kern_return_t    kr;

	if (task == TASK_NULL || task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	task_lock(task);

	kr = release_task_hold(task, TASK_HOLD_PIDSUSPEND);

	task_unlock(task);

#ifndef __DARLING__
	if ((KERN_SUCCESS == kr) && task->message_app_suspended) {
		iokit_task_app_suspended_changed(task);
	}
#endif // __DARLING__

	return kr;
}

/*
 *	task_read_deallocate:
 *
 *	Drop a reference on task read port.
 */
void
task_read_deallocate(
	task_read_t          task_read)
{
	return task_deallocate((task_t)task_read);
}

// </copied>

// <copied from="xnu://7195.141.2/osfmk/kern/zalloc.c">

kern_return_t
task_zone_info(
	__unused task_t                                 task,
	__unused mach_zone_name_array_t *namesp,
	__unused mach_msg_type_number_t *namesCntp,
	__unused task_zone_info_array_t *infop,
	__unused mach_msg_type_number_t *infoCntp)
{
	return KERN_FAILURE;
}

// </copied>

/* A prepared set holds actual send rights copied from its authenticated task.
 * Invalid sentinels are skipped; all valid names are checked before linkage. */
struct dtape_watchports {
 uint32_t count;
 struct task_watchports *prepared;
 ipc_port_t ports[TASK_MAX_WATCHPORT_COUNT];
};
int dtape_watchports_prepare(dtape_task_t *task, const uint32_t *names,
 uint32_t count, struct dtape_watchports **result) {
 if (!count || count > TASK_MAX_WATCHPORT_COUNT) return -22;
 struct dtape_watchports *set = malloc(sizeof(*set));
 if (!set) return -12;
 memset(set, 0, sizeof(*set));
 set->count = count;
 set->prepared = malloc(sizeof(struct task_watchports) + count * sizeof(struct task_watchport_elem));
 if (!set->prepared) { free(set); return -12; }
 memset(set->prepared, 0, sizeof(struct task_watchports) + count * sizeof(struct task_watchport_elem));
 for (uint32_t i = 0; i < count; ++i) {
  if (!MACH_PORT_VALID(names[i])) continue;
  ipc_object_t object = IO_NULL;
  if (ipc_object_copyin(task->xnu_task.itk_space, names[i],
      MACH_MSG_TYPE_COPY_SEND, &object, 0, NULL, 0) != KERN_SUCCESS) {
   dtape_watchports_release(set);
   return -22;
  }
  set->ports[i] = (ipc_port_t)object;
 }
 *result = set;
 return 0;
}
void dtape_watchports_release(struct dtape_watchports *set) {
 if (!set) return;
 for (uint32_t i = 0; i < set->count; ++i)
  if (IP_VALID(set->ports[i])) ipc_port_release_send(set->ports[i]);
 free(set->prepared);
 free(set);
}
int dtape_watchports_attach(dtape_task_t *task, dtape_thread_t *thread,
 struct dtape_watchports *set) {
 if (!task->xnu_task.active || !set) return -3;
 if (task->xnu_task.watchports) return -22;
 struct task_watchports *watchports = set->prepared;
 if (!watchports) return -22;
 set->prepared = NULL;
 task_reference(&task->xnu_task);
 thread_reference(&thread->xnu_thread);
 watchports->tw_task = &task->xnu_task;
 watchports->tw_thread = &thread->xnu_thread;
 watchports->tw_elem_array_count = set->count;
 os_ref_init(&watchports->tw_refcount, &task_watchports_refgrp);
 struct task_watchport_elem *previous[TASK_MAX_WATCHPORT_COUNT] = {};
 is_write_lock(task->xnu_task.itk_space);
 os_ref_count_t refs = task_add_turnstile_watchports_locked(&task->xnu_task,
  watchports, previous, set->ports, set->count);
 is_write_unlock(task->xnu_task.itk_space);
 if (!refs) task_watchports_deallocate(watchports);
 for (uint32_t i = 0; i < set->count && previous[i]; ++i)
  task_watchport_elem_deallocate(previous[i]);
 return 0;
}
void dtape_watchports_transfer(dtape_task_t *old_task, dtape_task_t *new_task,
 dtape_thread_t *thread) {
 task_transfer_turnstile_watchports(&old_task->xnu_task, &new_task->xnu_task,
  &thread->xnu_thread);
}
static uint32_t watchports_count_locked(dtape_task_t *task) {
 uint32_t count = 0;
 struct task_watchports *set = task->xnu_task.watchports;
 if (set) for (uint32_t i = 0; i < set->tw_elem_array_count; ++i)
  if (set->tw_elem[i].twe_port) ++count;
 return count;
}

uint32_t dtape_watchports_count(dtape_task_t *task) {
 is_write_lock(task->xnu_task.itk_space);
 uint32_t count = watchports_count_locked(task);
 is_write_unlock(task->xnu_task.itk_space);
 return count;
}

bool dtape_watchports_has(dtape_task_t *task) {
 is_write_lock(task->xnu_task.itk_space);
 bool present = task->xnu_task.watchports != NULL;
 is_write_unlock(task->xnu_task.itk_space);
 return present;
}

/* Authenticated own-process RPC; called under the process generation lock. */
static int ui_spawn_metadata_locked(dtape_task_t* task, uint32_t operation,
 uint64_t flags, uint32_t apptype, int32_t role, uint64_t* value) {
 int code = 0;
 if (operation == 6) {
  if (task->spawn_metadata_pending) code = -16;
  else if ((flags & ~UINT64_C(15)) ||
           ((flags & 2) ? ((flags >> 2) > 2) : (flags & 12)) ||
           (apptype != 0 && apptype != 0x100 && apptype != 0x200 && apptype != 0x400 && apptype != 0x300 && apptype != 0x600) ||
           (role < 0 || role > 4)) code = -45;
  else {
   task->pending_nano = flags;
   task->pending_apptype = apptype == 0x100 ? TASK_APPTYPE_APP_DEFAULT :
     apptype == 0x200 ? TASK_APPTYPE_APP_NONUI :
     apptype == 0x400 ? TASK_APPTYPE_DAEMON_INTERACTIVE :
     apptype == 0x600 ? TASK_APPTYPE_DAEMON_ADAPTIVE :
     apptype == 0x300 ? TASK_APPTYPE_DAEMON_STANDARD : 0;
   /* xnu-12377.1.9 task_policy.c:1984-1995. Only the role is
    * reported; scheduler/coalition policy queries stay unsupported. */
   task->pending_role = role == 1 ? TASK_FOREGROUND_APPLICATION :
     role == 2 ? TASK_DEFAULT_APPLICATION :
     role == 3 ? TASK_NONUI_APPLICATION :
     role == 4 ? TASK_BACKGROUND_APPLICATION : 0;
   task->spawn_metadata_pending = true;
  }
 } else if (operation == 7) task->spawn_metadata_pending = false;
 else if (operation == 8) *value = task->exec_nano;
 else if (operation == 9) *value = task->xnu_task.requested_policy.trp_apptype;
 else if (operation == 10) {
  ipc_importance_task_t imp = task->xnu_task.task_imp_base;
  *value = ipc_importance_task_is_marked_donor(imp) |
    ((uint64_t)ipc_importance_task_is_marked_live_donor(imp) << 1) |
    ((uint64_t)ipc_importance_task_is_marked_receiver(imp) << 2) |
    ((uint64_t)ipc_importance_task_is_marked_denap_receiver(imp) << 3);
 }
 else code = -22;
 return code;
}

int dtape_task_ui_spawn_metadata(dtape_task_t* task, uint32_t operation,
 uint64_t flags, uint32_t apptype, int32_t role, uint64_t* value) {
 task_lock(&task->xnu_task);
 int code = ui_spawn_metadata_locked(task, operation, flags, apptype, role, value);
 task_unlock(&task->xnu_task);
 return code;
}


/* Only the existing uniform, unthrottled task-policy model is admitted.
 * XNU task_policy.c:1119-1140 removes exit throttles and sets terminated.
 * Process owns dirty state and selects the termination signal
 * (kern_memorystatus.c:3775-3807). Policy effects requiring missing
 * scheduling/I/O backends stay unsupported.
 */
#include <proc_terminate_task.h>

#include <task_for_pid_permission.h>

/* The part of XNU's pid_suspend() and pid_resume() (bsd/vm/vm_unix.c) that
 * needs the task: permission, then the hold. Returns a Darwin errno. */
int dtape_task_pid_suspension(dtape_task_t* target, bool suspend, bool entitled) {
    dtape_task_t* caller = dtape_task_for_xnu_task(current_task());
    struct xsim_credential_subject subject;
    struct xsim_credentials credentials;
    int result = dtape_task_credential_snapshot(target, &credentials);
    if (result) return result == -3 ? ESRCH : EPERM;
    if (!entitled) {
        dtape_thread_t* thread = dtape_thread_for_xnu_thread(current_thread());
        if (xsim_credential_subject_capture(caller, thread, &subject) ||
            !xsim_task_for_pid_permitted(target == caller, &subject.subject, &credentials)) return EPERM;
    }
    switch (suspend ? task_pidsuspend(&target->xnu_task) : task_pidresume(&target->xnu_task)) {
    case KERN_SUCCESS: return 0;
    case KERN_INVALID_ARGUMENT: return EINVAL;
    default: return EPERM;
    }
}

extern int xsim_registered_proc_terminate(void*, int32_t, const struct xsim_credential_subject*);
kern_return_t xsim_proc_terminate(task_t task, int32_t pid, int32_t* result) {
    if (!task || task != current_task()) return KERN_INVALID_ARGUMENT;
    dtape_task_t* caller = dtape_task_for_xnu_task(task);
    dtape_thread_t* thread = dtape_thread_for_xnu_thread(current_thread());
    struct xsim_credential_subject subject = {0};
    *result = xsim_credential_subject_capture(caller, thread, &subject);
    if (!*result) *result = xsim_registered_proc_terminate(caller->context, pid, &subject);
    return KERN_SUCCESS;
}

/* Called with the process generation lock; policy belongs to Darwin objects,
 * never to the Linux worker executing this RPC. */
static int dataless_policy_locked(dtape_task_t* task, dtape_thread_t* thread,
 uint32_t command, uint32_t scope, int32_t policy, uint64_t* value) {
 if ((command != 1 && command != 2) || scope > 1) return -22;
 if (command == 2 && (policy < 0 || policy > 2)) return -22;
 int* slot = scope ? &thread->dataless_policy : &task->dataless_policy;
 if (command == 2) *slot = !scope && policy == 0 ? 1 : policy;
 else *value = *slot;
 return 0;
}

int dtape_task_dataless_policy(dtape_task_t* task, dtape_thread_t* thread,
 uint32_t command, uint32_t scope, int32_t policy, uint64_t* value) {
 task_lock(&task->xnu_task);
 int code = dataless_policy_locked(task, thread, command, scope, policy, value);
 task_unlock(&task->xnu_task);
 return code;
}

bool dtape_try_watchports(dtape_task_t* task, dtape_thread_t* thread, uint32_t op,
	uint64_t token, uint32_t count, int32_t child, int* code, uint64_t* value) {
	if (op == 5) {
		ipc_space_t space = task->xnu_task.itk_space;
		if (!lck_spin_try_lock(&space->is_lock_data)) return false;
		*value = watchports_count_locked(task);
		is_write_unlock(space);
		*code = 0;
		return true;
	}
	// Operation 10 queries importance state with additional locking.
	if (op < 6 || op > 12 || op == 10 || !task_lock_try(&task->xnu_task)) return false;
	*code = op <= 9 ? ui_spawn_metadata_locked(task, op, token, count, child, value)
		: dataless_policy_locked(task, thread, op - 10, count, child, value);
	task_unlock(&task->xnu_task);
	return true;
}

extern int xsim_registered_proc_lifecycle(void*, int32_t, uint32_t, uint64_t,
    const struct xsim_credential_subject*);
kern_return_t xsim_proc_lifecycle(task_t task, int32_t pid, uint32_t operation,
        uint64_t argument, int32_t* result) {
    if (!task || task != current_task()) return KERN_INVALID_ARGUMENT;
    dtape_task_t* caller = dtape_task_for_xnu_task(task);
    dtape_thread_t* thread = dtape_thread_for_xnu_thread(current_thread());
    struct xsim_credential_subject subject = {0};
    *result = xsim_credential_subject_capture(caller, thread, &subject);
    if (!*result) *result = xsim_registered_proc_lifecycle(caller->context,
        pid, operation, argument, &subject);
    return KERN_SUCCESS;
}
