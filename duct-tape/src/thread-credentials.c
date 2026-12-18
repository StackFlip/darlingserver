/* Darwin per-thread credential overrides and the authoritative group list
 * of the actual registered thread and task (xnu-12377.1.9 kern_prot.c). The
 * process credential lives in the duct-tape task, an override in the
 * duct-tape thread; both are guarded by the task lock. User memory is copied
 * only while that lock is released. Privilege always comes from the process
 * credential, as proc_suser does (kern_proc.c:1834-1842). MAC policy hooks
 * are not modeled. */
#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/thread.h>
#include <kern/task.h>
#include <kern/misc_protos.h>
#include <xsim-credentials.h>
#include <string.h>

extern void read_frandom(void* buffer, unsigned int numBytes);
extern uint64_t mach_absolute_time(void);
extern uint64_t xsim_registered_credential_fork_birth(void*);

/* A creating or forking caller's record is claimed within milliseconds of
 * its creation; an unclaimed record expires instead of blocking new ones. */
#define SLOT_LIFETIME_NS (5ull * 1000000000ull)
enum { ESRCH_ = 3, EFAULT_ = 14, EPERM_ = 1, EAGAIN_ = 35, EINVAL_ = 22, ENOTSUP_ = 45 };

static int privileged(const dtape_task_t* task) {
	return !(task->credentials.flags & XSIM_CRED_FORK_UNRESOLVED) && task->credentials.uid[XSIM_EFFECTIVE_ID] == 0;
}

/* kauth_cred_get (kern_credential.c:3446-3449): an override when present,
 * otherwise the current process credential. */
static const struct xsim_credentials* selected(const dtape_task_t* task, const dtape_thread_t* thread) {
	return thread->thread_credential.present ? &thread->thread_credential.cred : &task->credentials;
}

static void bump(dtape_task_t* task) {
	task->credential_state.version++;
}

static struct xsim_credential_slot* find_slot(struct xsim_credential_slot* slots, uint64_t key, uint64_t now) {
	for (unsigned i = 0; i < XSIM_CREDENTIAL_SLOTS; i++) {
		if (slots[i].used && slots[i].expires <= now) slots[i].used = 0;
		if (slots[i].used && slots[i].key == key) return &slots[i];
	}
	return NULL;
}

static struct xsim_credential_slot* free_slot(struct xsim_credential_slot* slots, uint64_t now) {
	for (unsigned i = 0; i < XSIM_CREDENTIAL_SLOTS; i++) {
		if (slots[i].used && slots[i].expires <= now) slots[i].used = 0;
		if (!slots[i].used) return &slots[i];
	}
	return NULL;
}

void dtape_task_credential_state_init(dtape_task_t* task) {
	memset(&task->credential_state, 0, sizeof(task->credential_state));
}

/* Process registration supplies the actual parent, under its task lock.
 * No handoff record is copied to a sibling. Until that parent binds one
 * record to this child generation, its inherited identity is unresolved. */
void dtape_task_credential_state_fork(dtape_task_t* task, dtape_task_t* parent) {
	task->credential_state.parent_eid = parent->p_ident.eid;
	task->credential_state.parent_generation = parent->xnu_task.audit_token.val[7];
	task->credential_state.fork_tracking = parent->credential_state.fork_tracking;
	if (parent->credential_state.fork_tracking) task->credentials.flags |= XSIM_CRED_FORK_UNRESOLVED;
}

void dtape_thread_credential_init(dtape_thread_t* thread) {
	memset(&thread->thread_credential, 0, sizeof(thread->thread_credential));
}

bool dtape_thread_credential_override(dtape_thread_t* thread, struct xsim_credentials* out) {
	task_t task = thread->xnu_thread.task;
	task_lock(task);
	bool present = thread->thread_credential.present;
	if (present) *out = thread->thread_credential.cred;
	task_unlock(task);
	return present;
}

/* Exec gives the new process the exec'ing thread's credential
 * (kern_fork.c:1047-1053, kern_exec.c:5433), then the effective IDs become
 * the saved IDs (kern_exec.c:7107-7121). The new main thread has no override. */
void dtape_task_exec_credentials(dtape_task_t* task, const struct xsim_credentials* exec) {
	task_lock(&task->xnu_task);
	task->credentials = *exec;
	xsim_credentials_exec(&task->credentials);
	dtape_task_sync_credentials(task);
	task_unlock(&task->xnu_task);
}

/* uthread_init (kern_fork.c:1338-1346): a non-workqueue thread created in
 * the same task inherits its creator's credential. The new thread claims
 * the creator's record before user code, in its first handle publication. */
static void claim_creation_locked(dtape_thread_t* thread, uintptr_t pthread_handle) {
	if (!pthread_handle) return;
	task_t xtask = thread->xnu_thread.task;
	dtape_task_t* task = dtape_task_for_xnu_task(xtask);
	struct xsim_credential_slot* slot = find_slot(task->credential_state.creations, pthread_handle, mach_absolute_time());
	if (slot) {
		thread->thread_credential.present = 1;
		thread->thread_credential.cred = slot->cred;
		slot->used = 0;
		bump(task);
	}
}

void dtape_thread_credential_claim_creation(dtape_thread_t* thread, uintptr_t handle) {
	if (!handle) return;
	task_t task = thread->xnu_thread.task;
	task_lock(task);
	claim_creation_locked(thread, handle);
	task_unlock(task);
}

bool dtape_try_thread_set_handles(dtape_thread_t* thread, uintptr_t handle, uintptr_t dispatch) {
	thread_t self = &thread->xnu_thread;
	task_t task = self->task;
	if (handle && !task_lock_try(task)) return false;
	if (!simple_lock_try(&self->sched_lock, LCK_GRP_NULL)) {
		if (handle) task_unlock(task);
		return false;
	}
	thread->pthread_handle = handle;
	thread->dispatch_qaddr = dispatch;
	thread_unlock(self);
	if (handle) {
		claim_creation_locked(thread, handle);
		task_unlock(task);
	}
	return true;
}

int xsim_thread_credential_groups(dtape_task_t* task, dtape_thread_t* thread, uint32_t groups[XSIM_NGROUPS], uint32_t* count) {
	task_lock(&task->xnu_task);
	if (task->credentials.flags & XSIM_CRED_FORK_UNRESOLVED) {task_unlock(&task->xnu_task);return -ENOTSUP_;}
	const struct xsim_credentials* cred = selected(task, thread);
	*count = cred->ngroups;
	memcpy(groups, cred->groups, sizeof(cred->groups));
	task_unlock(&task->xnu_task);
	return *count ? 0 : -ENOTSUP_;
}

/* setgroups_internal (kern_prot.c:1355-1394) with an already copied list.
 * An override receives the list; otherwise the process credential changes
 * and its token and P_SUGID follow (kauth_cred_proc_update). */
int xsim_thread_credential_setgroups(dtape_task_t* task, dtape_thread_t* thread, uint32_t count,
		const uint32_t* groups, uint32_t gmuid, uint32_t origin) {
	if (count > XSIM_NGROUPS) return -EINVAL_;
	task_lock(&task->xnu_task);
	int result = privileged(task) ? 0 : -EPERM_;
	if (!result) {
		if (thread->thread_credential.present) {
			xsim_credentials_setgroups(&thread->thread_credential.cred, count, groups, gmuid, origin);
			bump(task);
		} else if (xsim_credentials_setgroups(&task->credentials, count, groups, gmuid, origin) > 0) {
			dtape_task_sync_credentials(task);
		}
	}
	task_unlock(&task->xnu_task);
	return result;
}

/* Typed identity requests (kern_prot.c getuid..setregid). Getters read the
 * calling thread's selected credential; setters change the process. */
int xsim_thread_credential_typed(dtape_task_t* task, dtape_thread_t* thread, uint32_t operation,
		uint32_t first, uint32_t second, uint32_t* value) {
	task_lock(&task->xnu_task);
	int result = !task->xnu_task.active ? -3 : task->credentials.flags & XSIM_CRED_FORK_UNRESOLVED ? -ENOTSUP_ : 0;
	if (!result) {
		if (operation <= XSIM_GETEGID) {
			struct xsim_credentials cred = *selected(task, thread);
			result = xsim_credentials_apply(&cred, operation, first, second, value);
		} else {
			result = xsim_credentials_apply(&task->credentials, operation, first, second, value);
			if (!result) dtape_task_sync_credentials(task);
		}
	}
	task_unlock(&task->xnu_task);
	return result;
}

/* The selected subject with the version and lifetime identities that a
 * later authorization must revalidate. One task-lock section. */
int xsim_credential_subject_capture(dtape_task_t* task, dtape_thread_t* thread, struct xsim_credential_subject* out) {
	memset(out, 0, sizeof(*out));
	out->size = sizeof(*out);
	task_lock(&task->xnu_task);
	int result = !task->xnu_task.active ? -3 : task->credentials.flags & XSIM_CRED_FORK_UNRESOLVED ? -ENOTSUP_ : 0;
	if (!result) {
		out->selected = thread->thread_credential.present ? 1 : 0;
		out->subject = *selected(task, thread);
		out->process = task->credentials;
		out->version = task->credential_state.version;
		out->thread_id = thread->xnu_thread.thread_id;
		out->eternal_id = task->p_ident.eid;
		out->pid = task->saved_pid;
		out->generation = task->xnu_task.audit_token.val[7];
	}
	task_unlock(&task->xnu_task);
	return result;
}

static int settid(dtape_task_t* task, dtape_thread_t* thread, uint32_t uid, uint32_t gid) {
	struct xsim_thread_credential* own = &thread->thread_credential;
	/* kern_settid (kern_prot.c:1176-1228): process privilege first, then
	 * KAUTH_UID_NONE reverts an existing override; a set needs none. */
	if (!privileged(task)) return -EPERM_;
	if (uid == XSIM_KAUTH_UID_NONE) {
		if (!own->present) return -EPERM_;
		own->present = 0;
		memset(&own->cred, 0, sizeof(own->cred));
	} else {
		if (own->present) return -EPERM_;
		xsim_credentials_setuidgid(&own->cred, &task->credentials, uid, gid);
		own->present = 1;
		task->credential_state.fork_tracking = 1;
	}
	bump(task);
	return 0;
}

static int record(struct xsim_credential_slot* slots, uint64_t key, const struct xsim_credentials* cred, uint64_t now) {
	struct xsim_credential_slot* slot = find_slot(slots, key, now);
	if (!slot) slot = free_slot(slots, now);
	if (!slot) return -EAGAIN_;
	slot->used = 1;
	slot->creator = slot->child_eid = 0;
	slot->generation = slot->child_generation = 0;
	slot->key = key;
	slot->expires = now + SLOT_LIFETIME_NS;
	slot->cred = *cred;
	return 0;
}

static int operation_locked(dtape_task_t* task, dtape_thread_t* thread, uint32_t operation,
		uint32_t first, uint32_t second, uint64_t address,
		struct xsim_credentials* copied, uint64_t* token) {
	uint64_t now = mach_absolute_time();
	struct xsim_thread_credential* own = &thread->thread_credential;
	struct xsim_credential_slot* slot;
	if ((task->credentials.flags & XSIM_CRED_FORK_UNRESOLVED) && operation != XSIM_FORK_CLAIM) return -ENOTSUP_;
	switch (operation) {
	case XSIM_GETTID:
		/* gettid (kern_prot.c:322-345): no override is ESRCH. */
		if (!own->present) return -ESRCH_;
		*copied = own->cred;
		return 0;
	case XSIM_SETTID:
		return settid(task, thread, first, second);
	case XSIM_GETGROUPS:
		*copied = *selected(task, thread);
		return copied->ngroups ? 0 : -ENOTSUP_;
	case XSIM_THREAD_CREATE_PREPARE:
		/* Every creation replaces any stale record for this new thread. A
		 * workqueue thread (first != 0) inherits nothing. Without a pthread
		 * object the new thread could not claim a record. */
		if (own->present && !first) return address ? record(task->credential_state.creations, address, &own->cred, now) : -ENOTSUP_;
		if ((slot = find_slot(task->credential_state.creations, address, now))) slot->used = 0;
		return 0;
	case XSIM_THREAD_CREATE_ABORT:
		if ((slot = find_slot(task->credential_state.creations, address, now))) slot->used = 0;
		return 0;
	case XSIM_FORK_PREPARE:
		*token = 0;
		if (!task->credential_state.fork_tracking) return -ENOTSUP_;
		do read_frandom(token, sizeof(*token)); while (!*token || find_slot(task->credential_state.forks, *token, now));
		if (record(task->credential_state.forks, *token, selected(task, thread), now)) return -EAGAIN_;
		slot = find_slot(task->credential_state.forks, *token, now);
		slot->creator = thread->xnu_thread.thread_id;
		slot->generation = task->xnu_task.audit_token.val[7];
		slot->born_after = xsim_registered_credential_fork_birth(task->context);
		return 0;
	case XSIM_FORK_CLAIM: {
		/* forkproc (kern_fork.c:1047-1053): the child's process credential is
		 * the forking thread's credential; P_SUGID comes from the parent
		 * process (kern_fork.c:1037-1041). Only the registered child main
		 * thread can claim the parent's binding, once, before expiry. */
		slot = &task->credential_state.incoming_fork;
		if (!(task->credentials.flags & XSIM_CRED_FORK_UNRESOLVED) ||
		    thread->xnu_thread.thread_id != (uint32_t)task->saved_pid) return -EPERM_;
		if (!slot->used) return -EAGAIN_;
		if (slot->key != address || slot->expires <= now || slot->child_eid != task->p_ident.eid ||
		    slot->child_generation != task->xnu_task.audit_token.val[7]) return -EPERM_;
		uint32_t changed = task->credentials.changed;
		task->credentials = slot->cred;
		task->credentials.changed = changed;
		task->credentials.flags &= ~XSIM_CRED_FORK_UNRESOLVED;
		task->credential_state.completed_fork = address;
		slot->used = 0;
		dtape_task_sync_credentials(task);
		return 0;
	}
	case XSIM_FORK_RETIRE:
		if ((slot = find_slot(task->credential_state.forks, address, now))) {
			if (slot->creator != thread->xnu_thread.thread_id || slot->generation != task->xnu_task.audit_token.val[7]) return -EPERM_;
			slot->used = 0;
		}
		return 0;
	default:
		return -ENOTSUP_;
	}
}

/* Called only after Process verifies the live registered parent/child
 * relationship. Bind to both task generations and the preparing thread.
 * Repeated BIND polls acknowledge exactly this child's completed claim. */
int dtape_task_credential_fork_bind(dtape_task_t* parent, dtape_thread_t* creator,
		dtape_task_t* child, uint64_t token, uint64_t child_birth) {
	if (parent == child || creator->xnu_thread.task != &parent->xnu_task) return -EPERM_;
	task_lock(&parent->xnu_task);
	task_lock(&child->xnu_task);
	uint64_t now = mach_absolute_time();
	struct xsim_credential_slot* slot = find_slot(parent->credential_state.forks, token, now);
	int result = -EPERM_;
	if (!parent->xnu_task.active || !child->xnu_task.active) result = -ESRCH_;
	else if (slot && slot->creator == creator->xnu_thread.thread_id &&
	         child_birth > slot->born_after &&
	         slot->generation == parent->xnu_task.audit_token.val[7] &&
	         child->credential_state.parent_eid == parent->p_ident.eid &&
	         child->credential_state.parent_generation == parent->xnu_task.audit_token.val[7]) {
		if (slot->used == 1 && (child->credentials.flags & XSIM_CRED_FORK_UNRESOLVED) &&
		    !child->credential_state.incoming_fork.used && !child->credential_state.completed_fork) {
			slot->used = 2;
			slot->child_eid = child->p_ident.eid;
			slot->child_generation = child->xnu_task.audit_token.val[7];
			child->credential_state.incoming_fork = *slot;
			result = -EAGAIN_;
		} else if (slot->used == 2 && slot->child_eid == child->p_ident.eid &&
		           slot->child_generation == child->xnu_task.audit_token.val[7]) {
			result = -EAGAIN_;
			if (child->credential_state.completed_fork == token) {
				slot->used = 0;
				result = 0;
			}
		}
	}
	task_unlock(&child->xnu_task);
	task_unlock(&parent->xnu_task);
	return result;
}

extern int xsim_registered_credential_fork_bind(void*, dtape_thread_t*, uint32_t, uint64_t);

kern_return_t xsim_thread_credentials(task_t task, uint32_t operation, uint32_t first, uint32_t second,
		uint64_t address, uint64_t extra, int32_t* result, uint32_t* value) {
	if (task == TASK_NULL || task != current_task()) return KERN_INVALID_ARGUMENT;
	dtape_task_t* dtask = dtape_task_for_xnu_task(task);
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(current_thread());
	if (!thread || thread->xnu_thread.task != task) return KERN_INVALID_ARGUMENT;
	*value = 0;
	if (operation == XSIM_FORK_BIND) {
		*result = xsim_registered_credential_fork_bind(dtask->context, thread, first, address);
		return KERN_SUCCESS;
	}
	if (operation == XSIM_SETGROUPS || operation == XSIM_INITGROUPS) {
		/* setgroups1 (kern_prot.c:1335-1352): count, then copyin, then privilege. */
		uint32_t groups[XSIM_NGROUPS] = {0};
		if (first > XSIM_NGROUPS) *result = -EINVAL_;
		else if (first && (copyin)(address, groups, first * sizeof(uint32_t))) *result = -EFAULT_;
		else *result = xsim_thread_credential_setgroups(dtask, thread, first, groups,
			operation == XSIM_INITGROUPS ? second : XSIM_KAUTH_UID_NONE,
			operation == XSIM_INITGROUPS ? XSIM_GROUPS_INITGROUPS : XSIM_GROUPS_SETGROUPS);
		return KERN_SUCCESS;
	}
	if (operation == XSIM_CREDENTIAL_SUBJECT) {
		struct xsim_credential_subject subject;
		if (extra != sizeof(subject)) *result = -EINVAL_;
		else if ((*result = xsim_credential_subject_capture(dtask, thread, &subject)) == 0 &&
				(copyout)(&subject, address, sizeof(subject))) *result = -EFAULT_;
		return KERN_SUCCESS;
	}
	struct xsim_credentials copied;
	uint64_t token = 0;
	task_lock(task);
	*result = task->active ? operation_locked(dtask, thread, operation, first, second, address, &copied, &token) : -3;
	task_unlock(task);
	if (*result) return KERN_SUCCESS;
	if (operation == XSIM_GETTID) {
		/* suword order: the UID is stored before the GID. */
		if ((copyout)(&copied.uid[XSIM_REAL_ID], address, sizeof(uint32_t))) *result = -EFAULT_;
		else if ((copyout)(&copied.gid[XSIM_REAL_ID], extra, sizeof(uint32_t))) *result = -EFAULT_;
	} else if (operation == XSIM_GETGROUPS) {
		/* getgroups (kern_prot.c:419-449): size 0 asks for the count, a
		 * smaller buffer is EINVAL, and the effective GID is element 0. */
		int32_t capacity = (int32_t)first;
		if (capacity != 0 && capacity < (int32_t)copied.ngroups) *result = -EINVAL_;
		else if (capacity != 0 && (copyout)(copied.groups, address, copied.ngroups * sizeof(uint32_t))) *result = -EFAULT_;
		else *value = copied.ngroups;
	} else if (operation == XSIM_FORK_PREPARE) {
		if ((copyout)(&token, address, sizeof(token))) {
			task_lock(task);
			struct xsim_credential_slot* slot = token ? find_slot(dtask->credential_state.forks, token, mach_absolute_time()) : NULL;
			if (slot) slot->used = 0;
			task_unlock(task);
			*result = -EFAULT_;
		}
	}
	return KERN_SUCCESS;
}
