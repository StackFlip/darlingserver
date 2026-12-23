#ifndef _DARLINGSERVER_DUCT_TAPE_THREAD_H_
#define _DARLINGSERVER_DUCT_TAPE_THREAD_H_

#include <kern/thread.h>
#include <darlingserver/duct-tape/locks.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/condvar.h>
#include <darlingserver/duct-tape/thread-state.h>

#include <sys/event.h>

typedef struct dtape_thread dtape_thread_t;

struct dtape_opaque_ksyn_waitq_element {
	// more than enough for the actual structure (should be a max of 56 bytes)
	char opaque[64];
};

typedef struct dtape_thread_user_state {
	LIST_ENTRY(dtape_thread_user_state) link;

	// the state in the layout of the task's architecture
	union {
		struct {
			x86_thread_state_t thread_state;
			x86_float_state_t float_state;
		};
		struct {
			dtape_arm64_thread_state_t arm_thread_state;
			dtape_arm64_float_state_t arm_float_state;
		};
	};
} dtape_thread_user_state_t;

typedef LIST_HEAD(dtape_thread_user_state_head, dtape_thread_user_state) dtape_thread_user_state_head_t;

/* Bounded vector transport context belongs to the actual Darwin thread,
 * including across server microthread suspension; never Linux thread-local. */
struct xsim_mach_aux_context {
 uint64_t send_msg, send_aux, recv_aux;
 uint32_t send_aux_size, recv_aux_size;
 uint32_t required_aux_size, delivered_aux_size;
 bool receiving;
};
extern mach_msg_return_t xsim_mach_aux_copyin(ipc_kmsg_t, uint64_t);
extern mach_msg_return_t xsim_mach_aux_copyout(ipc_kmsg_t);
extern bool xsim_mach_aux_too_large(ipc_kmsg_t, thread_t);
extern void xsim_mach_aux_begin_receive(void);
extern void xsim_mach_aux_free(ipc_kmsg_t);

struct dtape_thread {
	void* context;
	struct xsim_mach_aux_context* mach_aux_context;
	/* while a kqueue channel receives on this thread: whether the queue still held messages when it was unlocked */
	bool* kq_has_more_events;
	const char* name;
	uintptr_t pthread_handle;
	uintptr_t dispatch_qaddr;
	/* settid override; guarded by the owning task's lock */
	struct xsim_thread_credential thread_credential;
	struct kevent_ctx_s kevent_ctx;
	dtape_thread_user_state_head_t user_states;
	dtape_thread_user_state_t default_state;
	bool processing_signal;

	// Active Mach message vector receive. A vector with only the message
	// buffer still validates that the queued message has no auxiliary data.
	struct {
		bool enabled;
		bool linear;
		uint64_t address;
		uint32_t capacity;
		uint32_t required;
	} receive_auxiliary;
	// The task a message is received for while its voucher is redeemed, when that is not the task this thread
	// belongs to: a channel worker receives for the guest that owns the port. The task is alive for that time.
	task_t voucher_receiver;
	// set for a receive the task waits for itself when the port's shared queue is empty (mach_msg_sq_receive);
	// dtape_sq_mqueue_receive() then sets `sq_local_wait_result` instead of leaving the mode
	bool sq_local_wait;
	bool sq_local_wait_result;

	// The CPU time and age at which `cpu_usage` (THREAD_BASIC_INFO) was last worked out.
	uint64_t cpu_usage_time_us;
	uint64_t cpu_usage_age_us;
	integer_t cpu_usage;

	bool waiting_suspended;
	// set (with the thread locked) when thread_unblock() ends a wait, cleared once the woken thread has picked up its
	// wait result. while it is set, the wait has already been completed (e.g. a receive has been handed its message)
	// and must not be turned into an interruption; see dtape_thread_sigexc_enter()
	bool wakeup_pending;
	// set when a signal arrived while `wakeup_pending` was set: the woken call runs on, but the next interruptible wait
	// it starts before it returns is interrupted at once. cleared then, or once the interrupted call is done
	// (dtape_thread_sigexc_enter2())
	bool interrupt_deferred;
	// set when an interrupt of Darling's own machinery (a thread suspension, a server-to-client call) ended the
	// thread's wait: XNU would not have ended it, so a semaphore wait asks the client to wait again
	// (DSERVER_RPC_RESTART; see semaphore_wait_continue()). cleared then, or once the interrupted call is done
	bool wait_restart;
	dtape_mutex_t suspension_mutex;
	dtape_condvar_t suspension_condvar;

	//
	// uthread stuff for psynch
	//
	struct dtape_opaque_ksyn_waitq_element kwe;
	lck_mtx_t  *uu_mtx;
	uint16_t uu_pri;
	caddr_t uu_wchan;
	int (*uu_continuation)(int);
	const char* uu_wmesg;
	int uu_flag;

	struct thread xnu_thread;

	/* Publish a wait atomically with the server microthread suspension. */
	libsimple_lock_t wait_publication_lock;
 int dataless_policy;
};

void dtape_thread_credential_init(dtape_thread_t* thread);
void dtape_thread_credential_claim_creation(dtape_thread_t* thread, uintptr_t pthread_handle);
int xsim_thread_credential_typed(dtape_task_t* task, dtape_thread_t* thread, uint32_t operation,
	uint32_t first, uint32_t second, uint32_t* value);

__attribute__((always_inline))
static dtape_thread_t* dtape_thread_for_xnu_thread(thread_t xnu_thread) {
	if (!xnu_thread) {
		return NULL;
	}
	return (dtape_thread_t*)((char*)xnu_thread - offsetof(dtape_thread_t, xnu_thread));
};

/* Use the same capacity and required-size rules in ordinary and shared queues. */
static inline bool dtape_receive_message_too_large(dtape_thread_t* thread, mach_msg_size_t auxiliary_size,
    mach_msg_size_t message_size, mach_msg_size_t trailer_size, mach_msg_size_t capacity)
{
	uint64_t needed = (uint64_t)message_size + trailer_size;
	if (thread != NULL && thread->receive_auxiliary.enabled) {
		thread->receive_auxiliary.required = auxiliary_size;
		if (thread->receive_auxiliary.linear) {
			needed += auxiliary_size;
		} else if (auxiliary_size > thread->receive_auxiliary.capacity) {
			return true;
		}
	}
	return needed > capacity;
}

__attribute__((always_inline))
static dtape_task_t* dtape_task_for_thread(dtape_thread_t* thread) {
	if (!thread) {
		return NULL;
	}
	return dtape_task_for_xnu_task(thread->xnu_thread.task);
};

#endif // _DARLINGSERVER_DUCT_TAPE_THREAD_H_
