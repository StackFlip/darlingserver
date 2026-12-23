#ifndef _DARLINGSERVER_DUCT_TAPE_TASK_H_
#define _DARLINGSERVER_DUCT_TAPE_TASK_H_

#include <kern/task.h>
#include <darlingserver/duct-tape/sq_state.h>
#include <xsim-credentials.h>

#include <darlingserver/rpc.h>
#include <darlingserver/duct-tape/condvar.h>
#include <darlingserver/duct-tape/types.h>

typedef struct dtape_task dtape_task_t;

struct proc_ident {
	dtape_eternal_id_t eid;
};

struct dtape_task {
	void* context;
	uint32_t saved_pid;
	dserver_rpc_architecture_t architecture;
	bool has_sigexc;
	struct proc* bsd_proc;
	struct dtape_sq_region* sq_region;
	dtape_sq_state_t sq_state;
	uint64_t dyld_info_addr;
	uint64_t dyld_info_length;
	dtape_mutex_t dyld_info_lock;
	dtape_condvar_t dyld_info_condvar;
	struct proc_ident p_ident;
	struct xsim_credentials credentials;
	struct xsim_task_credential_state credential_state;
	struct task xnu_task;
 /* v31: state for this own-task exec only; no scheduler promotion. */
 uint32_t exec_nano, pending_nano;
 int32_t pending_apptype, pending_role;
 bool spawn_metadata_pending;
 struct dtape_sync_loop *sync_ipc_loops;
 int dataless_policy;
 uint32_t cached_self_port_name;
	// the signal exceptions (EXC_SOFTWARE with EXC_SOFT_SIGNAL) that threads of the task wait on right now. XNU holds a
	// traced process stopped (SSTOP) while the debugger handles one, and wait4(2) reports that stop once
	// (bsd/kern/kern_sig.c issignal(), bsd/kern/kern_exit.c wait1continue()): `sigexc_stop_unreported` is the inverse of the P_LWAITED
	// bit, set when a stop starts and cleared by dtape_task_take_sigexc_stop(). The stop ends when the debugger replies
	// to the exception; XNU ends it at PT_CONTINUE/PT_THUPDATE (bsd/kern/mach_process.c), a little later
	libsimple_lock_t sigexc_stop_lock;
	unsigned sigexc_stops;
	int sigexc_stop_signal;
	bool sigexc_stop_unreported;
};

__attribute__((always_inline))
static dtape_task_t* dtape_task_for_xnu_task(task_t xnu_task) {
	if (!xnu_task) {
		return NULL;
	}
	return (dtape_task_t*)((char*)xnu_task - offsetof(dtape_task_t, xnu_task));
};

dtape_task_t* dtape_task_for_proc(struct proc* proc);
void dtape_task_init(void);

// brackets a thread's wait for the debugger's reply to a signal exception (bsd_signal_number: the BSD signal number)
void dtape_task_sigexc_stop_begin(dtape_task_t* task, int bsd_signal_number);
void dtape_task_sigexc_stop_end(dtape_task_t* task);

void dtape_task_sync_credentials(dtape_task_t* task);
void dtape_task_credential_state_init(dtape_task_t* task);
void dtape_task_credential_state_fork(dtape_task_t* task, dtape_task_t* parent);

#endif // _DARLINGSERVER_DUCT_TAPE_TASK_H_
