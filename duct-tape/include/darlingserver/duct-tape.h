#ifndef _DARLINGSERVER_DUCT_TAPE_H_
#define _DARLINGSERVER_DUCT_TAPE_H_

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include <libsimple/lock.h>
#include <darlingserver/rpc.internal.h>
#include <darlingserver/rpc-supplement.h>
#include <darlingserver/rpc.h>

#include <darlingserver/duct-tape/types.h>
#include <darlingserver/duct-tape/hooks.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef __cplusplus
extern thread_local dtape_thread_t* dtape_tls_current_thread;
#else
extern _Thread_local dtape_thread_t* dtape_tls_current_thread;
#endif

void dtape_init(const dtape_hooks_t* hooks);
void dtape_init_in_thread(void);
void dtape_deinit(void);

// False leaves the request uncommitted for stackful execution.
bool dtape_semaphore_try(uint32_t name, bool signal);
bool dtape_try_port_refs(uint32_t target, uint32_t name, int32_t right, int32_t delta);
bool dtape_try_port_batch(const uint32_t* names, uint32_t count);
bool dtape_try_port_type(uint32_t target, uint32_t name, uint64_t address, int* result);
enum dtape_self_kind { DTAPE_SELF_TASK, DTAPE_SELF_THREAD, DTAPE_SELF_HOST };
bool dtape_try_self(enum dtape_self_kind kind, uint32_t* name);
bool dtape_try_thread_set_handles(dtape_thread_t* thread, uintptr_t handle, uintptr_t dispatch);
bool dtape_try_watchports(dtape_task_t* task, dtape_thread_t* thread, uint32_t op,
	uint64_t token, uint32_t count, int32_t child, int* code, uint64_t* value);

uint32_t dtape_task_self_trap(void);
uint32_t dtape_host_self_trap(void);
uint32_t dtape_thread_self_trap(void);
uint32_t dtape_mach_reply_port(void);
uint32_t dtape_thread_get_special_reply_port(void);
uint32_t dtape_mk_timer_create(void);

DSERVER_DTAPE_DECLS;

typedef void (*dtape_kqchan_mach_port_notification_callback_f)(void* context);

/**
 * The threshold beyond which thread IDs are considered IDs for kernel threads.
 * Thread IDs lower than this value are reserved for userspace threads.
 * Thread IDs greater than or equal to this value are reserved for kernelspace threads.
 *
 * This should NOT be used to differentiate kernelspace threads from userspace ones.
 * This is simply used as a convenient cutoff beyond which we do not expect Linux to actually assign
 * thread IDs within our namespace. In practice, there should be no difference between the way userspace
 * and kernelspace threads are handled in the duct-tape code.
 *
 * This is used as the starting offset for thread IDs for kernelspace threads (which do not have a "real" managed Darling thread backing them).
 */
#define DTAPE_KERNEL_THREAD_ID_THRESHOLD (1ULL << 22)

/**
 * Creates a new duct-tape task. The caller receives a reference on the new task.
 *
 * An @p nsid value of `0` indicates the task being created is the kernel task.
 */
dtape_task_t* dtape_task_create(dtape_task_t* parent_task, uint32_t nsid, void* context, dserver_rpc_architecture_t architecture);
struct dtape_watchports;
int dtape_watchports_prepare(dtape_task_t*, const uint32_t*, uint32_t, struct dtape_watchports**);
void dtape_watchports_release(struct dtape_watchports*);
int dtape_watchports_attach(dtape_task_t*, dtape_thread_t*, struct dtape_watchports*);
void dtape_watchports_transfer(dtape_task_t*, dtape_task_t*, dtape_thread_t*);
int dtape_task_dataless_policy(dtape_task_t*, dtape_thread_t*, uint32_t, uint32_t, int32_t, uint64_t*);
int dtape_task_ui_spawn_metadata(dtape_task_t*, uint32_t, uint64_t, uint32_t, int32_t, uint64_t*);
uint32_t dtape_watchports_count(dtape_task_t*);
int dtape_fileport_makeport(dtape_task_t*, int*, uint32_t*);
void dtape_fileport_deallocate_name(dtape_task_t*, uint32_t);
int dtape_fileport_makefd(dtape_task_t*, uint32_t, int*);
int dtape_task_map_named_fast(
	dtape_task_t* task,
	uint32_t port_name,
	uint64_t reserved_addr,
	uint64_t reserved_size,
	uint64_t initial_size,
	uint64_t mask,
	int flags,
	uint64_t offset,
	int copy,
	int cur_protection,
	int max_protection,
	int inheritance,
	int* out_fd,
	uint64_t* out_file_offset,
	uint64_t* out_map_size,
	uint64_t* out_within_page,
	int* out_linux_prot,
	int* out_effective_max,
	int* out_fd_owned,
	void** out_deferred_port,
	uint64_t* out_arena_id,
	uint32_t* out_arena_slot);
void dtape_finish_map_named_fast(
	void* deferred_port);
int dtape_task_make_named_copy_fast(
	dtape_task_t* task,
	int backing_fd,
	uint64_t map_size,
	uint64_t data_offset,
	uint32_t protections,
	uint32_t* out_port_name);
int dtape_copy_arena_register(
	dtape_task_t* owner_task,
	int backing_fd,
	uint64_t size,
	uint64_t* out_arena_id,
	int* out_status_fd);
int dtape_copy_arena_open_ro(
	uint64_t arena_id,
	int* out_ro_fd,
	uint64_t* out_size);
void dtape_copy_arena_release_owner(dtape_task_t* owner_task);
void dtape_copy_arena_slot_release_by_id(uint64_t arena_id, uint32_t slot_idx);
int dtape_task_make_named_copy_arena(
	dtape_task_t* task,
	uint64_t arena_id,
	uint32_t slot_idx,
	uint64_t map_size,
	uint64_t data_offset,
	uint32_t protections,
	uint32_t* out_port_name);
int dtape_workloop_sync_ipc_validate(dtape_task_t*, uint32_t, uint64_t*);
void dtape_sync_ipc_init(void);
void dtape_sync_ipc_task_dying(dtape_task_t*);
void dtape_sync_ipc_thread_dying(dtape_thread_t*);
bool dtape_watchports_has(dtape_task_t*);
void dtape_iokit_power_init(void);
void dtape_iokit_power_publish(uint64_t inhibit_delay_max_usec, uint32_t flags);
void dtape_iokit_power_event(uint16_t type, uint32_t flags, int32_t status, uint64_t sequence, uint64_t value);

// These run in a microthread. Copy resolves a send right in the current task and preserves literal null/dead names.
// Set consumes a real right on success. A null right clears the child's bootstrap port.
typedef struct dtape_spawn_port_actions dtape_spawn_port_actions_t;
int dtape_spawn_port_actions_prepare(const uint32_t* names, uint32_t bootstrap_count,
	uint32_t registered_count, dtape_spawn_port_actions_t** prepared);
int dtape_spawn_port_actions_apply(dtape_task_t* child, dtape_spawn_port_actions_t* actions);
void dtape_spawn_port_actions_destroy(dtape_spawn_port_actions_t* actions);
dtape_thread_t* dtape_thread_create(dtape_task_t* task, uint64_t nsid, void* context);
/**
 * Records the shared-memory object mapped at @p address in @p task. The
 * descriptor must cover @p size bytes from offset zero. The task map takes
 * ownership of @p fd, including on failure.
 *
 * Returns zero or an errno value.
 */
int dtape_task_register_shared_memory(dtape_task_t* task, int fd, uint64_t address, uint64_t size);

/**
 * Forgets or trims every registered shared-memory range overlapping the
 * page-aligned half-open range [address, address + size).
 *
 * Returns zero or an errno value.
 */
int dtape_task_unregister_shared_memory(dtape_task_t* task, uint64_t address, uint64_t size);

dtape_kqchan_mach_port_t* dtape_kqchan_mach_port_create(dtape_task_t* owning_task, uint32_t port, uint64_t receive_buffer, uint64_t receive_buffer_size, uint64_t saved_filter_flags, dtape_kqchan_mach_port_notification_callback_f notification_callback, void* context);
/**
 * Makes `host_info()` report @p memory_size bytes of memory; 0 reports the host's memory again.
 */
void dtape_host_set_memory_size(uint64_t memory_size);

dtape_semaphore_t* dtape_semaphore_create(dtape_task_t* owning_task, int initial_value);

/**
 * Internal variant of dtape_fileport_makeport() for descriptors carrying an additional service hold.
 * release(context) runs exactly once, also if allocation or publication fails.
 */
int dtape_fileport_makeport_with_release(dtape_task_t* task, int* fd, uint32_t* out_port_name,
    void (*release)(void*), void* context);

/** @param entitled whether the caller holds the entitlement for restricted intervals (PRIV_WORK_INTERVAL) */
int dtape_work_interval_ctl(uint32_t operation, uint64_t interval, uint64_t argument, uint64_t length, bool entitled);
int dtape_work_interval_instance(uint32_t phase, uint64_t interval, uint64_t start, uint64_t deadline,
                                uint64_t finish, uint64_t complexity);

void dtape_kqchan_mach_port_destroy(dtape_kqchan_mach_port_t* kqchan);
void dtape_semaphore_destroy(dtape_semaphore_t* semaphore);

/**
 * Ends every current and future wait on the semaphore, but keeps the semaphore itself: the waiters may still use it
 * until the last of them is done and someone destroys it.
 */
void dtape_semaphore_cancel(dtape_semaphore_t* semaphore);

void dtape_thread_entering(dtape_thread_t* thread);
void dtape_thread_exiting(dtape_thread_t* thread);
void dtape_thread_set_handles(dtape_thread_t* thread, uintptr_t pthread_handle, uintptr_t dispatch_qaddr);
/**
 * Returns the thread corresponding to the given thread port.
 *
 * @warning It is VERY important that the caller ensures the thread cannot die while we're looking it up.
 *          This can be accomplished, for example, by locking the global thread list before the call.
 */
dtape_thread_t* dtape_thread_for_port(uint32_t thread_port);
void* dtape_thread_context(dtape_thread_t* thread);
int dtape_thread_load_state_from_user(dtape_thread_t* thread, uintptr_t thread_state_address, uintptr_t float_state_address);
int dtape_thread_save_state_to_user(dtape_thread_t* thread, uintptr_t thread_state_address, uintptr_t float_state_address);
void dtape_thread_process_signal(dtape_thread_t* thread, int bsd_signal_number, int linux_signal_number, int code, uintptr_t signal_address);
// Returns whether the suspension is over. False: the wait was interrupted for a signal and has to be made again after it.
bool dtape_thread_wait_while_user_suspended(dtape_thread_t* thread);
void dtape_thread_retain(dtape_thread_t* thread);
void dtape_thread_release(dtape_thread_t* thread);
void dtape_thread_sigexc_enter(dtape_thread_t* thread, bool transparent);
bool dtape_thread_needs_return_cleanup(dtape_thread_t* thread);
void dtape_thread_returning_to_user(dtape_thread_t* thread);
void dtape_thread_sigexc_exit(dtape_thread_t* thread);
void dtape_thread_sigexc_enter2(dtape_thread_t* thread);
void dtape_thread_dying(dtape_thread_t* thread);
void dtape_thread_abort_wait(dtape_thread_t* thread);

struct xsim_credentials;
struct xsim_credential_subject;
int dtape_task_uidgid(dtape_task_t* task, int new_uid, int new_gid, int* old_uid, int* old_gid);
int dtape_task_credential_snapshot(dtape_task_t* task, struct xsim_credentials* out);
void dtape_task_initialize_credentials(dtape_task_t* task, const struct xsim_credentials* initial);
/* Per-thread Darwin credentials: native/darlingserver/thread-credentials.c. */
bool dtape_thread_credential_override(dtape_thread_t* thread, struct xsim_credentials* out);
void dtape_task_exec_credentials(dtape_task_t* task, const struct xsim_credentials* exec);
int xsim_thread_credential_groups(dtape_task_t* task, dtape_thread_t* thread, uint32_t groups[16], uint32_t* count);
int xsim_thread_credential_setgroups(dtape_task_t* task, dtape_thread_t* thread, uint32_t count, const uint32_t* groups, uint32_t gmuid, uint32_t origin);
int xsim_credential_subject_capture(dtape_task_t* task, dtape_thread_t* thread, struct xsim_credential_subject* out);
void dtape_sq_sandbox(dtape_task_t* task, bool unconfined, bool tracing);
void dtape_sq_catalog_changed(void);
void dtape_sq_stats(uint32_t* latched, uint64_t* hits);
void dtape_sq_signing_changed(dtape_task_t* task);
int dtape_mach_port_deallocate_batch(const uint32_t* names, uint32_t count);
bool dtape_sq_attach(dtape_task_t* task, void* s_map, void* q_map);
int dtape_thread_pthread_canceled(dtape_thread_t* thread, int action);
bool dtape_thread_pthread_testcancel(dtape_thread_t* thread);
bool dtape_thread_pthread_markcancel(dtape_thread_t* thread, bool* interrupt);
void dtape_task_retain(dtape_task_t* task);
void dtape_task_release(dtape_task_t* task);
void dtape_task_dying(dtape_task_t* task);

// pid_suspend() and pid_resume() of a program by the current one; `entitled` when the caller may do that to any program.
// Returns a Darwin errno.
int dtape_task_pid_suspension(dtape_task_t* target, bool suspend, bool entitled);
void dtape_task_set_dyld_info(dtape_task_t* task, uint64_t address, uint64_t length);
void dtape_task_set_sigexc_enabled(dtape_task_t* task, bool enabled);

/**
 * Whether a thread of the task waits for a debugger to handle a signal exception that no earlier call reported.
 * Returns true at most once per stop and sets *bsd_signal_number to the signal.
 */
bool dtape_task_take_sigexc_stop(dtape_task_t* task, int* bsd_signal_number);
void dtape_task_get_proc_identifiers(dtape_task_t* task, uint64_t* unique_id,
	uint64_t* parent_unique_id, int32_t* pid_version);
uint32_t dtape_task_pidversion(dtape_task_t* task);
bool dtape_task_try_resume(dtape_task_t* task);

/**
 * Invoked when a timer armed by an earlier call to the timer_arm hook expires.
 *
 * It is allowed to be invoked spuriously.
 */
void dtape_timer_fired(void);

bool dtape_kqchan_mach_port_try_modify(dtape_kqchan_mach_port_t* channel, uint64_t buffer, uint64_t size, uint64_t flags, bool* out_has_more_events);
bool dtape_kqchan_mach_port_try_fill(dtape_kqchan_mach_port_t* channel, dserver_kqchan_reply_mach_port_read_t* reply, bool* filled, bool* out_has_more_events);
void dtape_kqchan_mach_port_modify(dtape_kqchan_mach_port_t* kqchan, uint64_t receive_buffer, uint64_t receive_buffer_size, uint64_t saved_filter_flags, bool* out_has_more_events);
void dtape_kqchan_mach_port_disable_notifications(dtape_kqchan_mach_port_t* kqchan);
bool dtape_kqchan_mach_port_fill(dtape_kqchan_mach_port_t* kqchan, dtape_thread_t* requester, dserver_kqchan_reply_mach_port_read_t* reply, uint64_t default_buffer, uint64_t default_buffer_size, bool stack_data, bool* out_has_more_events);
bool dtape_kqchan_mach_port_has_events(dtape_kqchan_mach_port_t* kqchan);
bool dtape_thread_is_waiting(dtape_thread_t* thread);

void dtape_semaphore_up(dtape_semaphore_t* semaphore);
dtape_semaphore_wait_result_t dtape_semaphore_down(dtape_semaphore_t* semaphore);
dtape_semaphore_wait_result_t dtape_semaphore_down_timeout_ms(dtape_semaphore_t* semaphore, uint32_t timeout_ms);
bool dtape_semaphore_down_simple(dtape_semaphore_t* semaphore);

uint64_t dtape_debug_task_port_count(dtape_task_t* task);
uint64_t dtape_debug_task_list_ports(dtape_task_t* task, dtape_debug_task_list_ports_iterator_f iterator, void* context);
uint64_t dtape_debug_portset_list_members(dtape_task_t* task, uint32_t portset, dtape_debug_portset_list_members_iterator_f iterator, void* context);
uint64_t dtape_debug_port_list_messages(dtape_task_t* task, uint32_t port, dtape_debug_port_list_messages_iterator_f iterator, void* context);

#ifdef __cplusplus
};
#endif

#endif // _DARLINGSERVER_DUCT_TAPE_H_
