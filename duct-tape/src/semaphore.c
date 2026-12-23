#include <darlingserver/duct-tape/semaphore.h>
#include <darlingserver/duct-tape/task.h>

#include <mach/semaphore.h>
#include <mach/task.h>
#include <kern/task.h>

#include <stdlib.h>

dtape_semaphore_t* dtape_semaphore_create(dtape_task_t* owning_task, int initial_value) {
	dtape_semaphore_t* semaphore = malloc(sizeof(dtape_semaphore_t));
	if (!semaphore) {
		return NULL;
	}

	semaphore->owning_task = owning_task;
	semaphore->cancelled = false;

	if (semaphore_create(&semaphore->owning_task->xnu_task, &semaphore->xnu_semaphore, 0, initial_value) != KERN_SUCCESS) {
		free(semaphore);
		return NULL;
	}

	// Queued thread cleanup can outlive process death and its task base reference.
	dtape_task_retain(owning_task);
	return semaphore;
};

// Whether the semaphore was ended, by us or by the death of its owning task.
static bool dtape_semaphore_ended(dtape_semaphore_t* semaphore) {
	if (__atomic_load_n(&semaphore->cancelled, __ATOMIC_ACQUIRE)) {
		return true;
	}
	dtape_task_t* owner = semaphore->owning_task;
	task_lock(&owner->xnu_task);
	bool ended = !owner->xnu_task.active;
	task_unlock(&owner->xnu_task);
	return ended;
};

void dtape_semaphore_cancel(dtape_semaphore_t* semaphore) {
	if (__atomic_exchange_n(&semaphore->cancelled, true, __ATOMIC_ACQ_REL)) {
		return;
	}
	// semaphore_destroy() consumes a reference in every case; the wrapper keeps its own until it is destroyed.
	semaphore_reference(semaphore->xnu_semaphore);
	semaphore_destroy(&semaphore->owning_task->xnu_task, semaphore->xnu_semaphore);
};

void dtape_semaphore_destroy(dtape_semaphore_t* semaphore) {
	dtape_task_t* owner = semaphore->owning_task;
	kern_return_t result = semaphore_destroy(&owner->xnu_task, semaphore->xnu_semaphore);
	if (result != KERN_SUCCESS) {
		// XNU semaphore_destroy_all clears owner/active without consuming this
		// wrapper's reference. A later semaphore_destroy then consumes that
		// real reference and returns KERN_INVALID_ARGUMENT. This is cancellation
		// only after actual task death or dtape_semaphore_cancel(); unexpected live-owner failures still panic.
		if (result != KERN_INVALID_ARGUMENT || !dtape_semaphore_ended(semaphore)) {
			panic("Failed to destroy duct-taped XNU semaphore");
		}
	}

	dtape_task_release(owner);
	free(semaphore);
};

void dtape_semaphore_up(dtape_semaphore_t* semaphore) {
	kern_return_t result = semaphore_signal(semaphore->xnu_semaphore);
	if (result != KERN_SUCCESS) {
		// XNU task_terminate -> semaphore_destroy_all deactivates the task's
		// semaphores while an S2C call unwinds, so semaphore_signal returns
		// KERN_TERMINATED. Only ignore after actual task death or
		// dtape_semaphore_cancel(); unexpected live-owner failures still panic.
		if (result != KERN_TERMINATED || !dtape_semaphore_ended(semaphore)) {
			panic("Failed to raise up-count of duct-taped XNU semaphore");
		}
	}
};

static dtape_semaphore_wait_result_t _dtape_semaphore_map_wait_result(kern_return_t kr) {
	switch (kr) {
		case KERN_SUCCESS:
			return dtape_semaphore_wait_result_ok;
		case KERN_ABORTED:
			return dtape_semaphore_wait_result_interrupted;
		case KERN_TERMINATED:
			// The semaphore was destroyed under the waiter (XNU semaphore_destroy_internal
			// wakes it with THREAD_RESTART). Report the destruction truthfully and
			// distinctly from an abort; callers that only need "the wait ended" use
			// dtape_semaphore_down_simple().
			return dtape_semaphore_wait_result_terminated;
		case KERN_OPERATION_TIMED_OUT:
			// No internal waiter arms a deadline in dtape_semaphore_down;
			// dtape_semaphore_down_timeout_ms reports timeouts truthfully here.
			return dtape_semaphore_wait_result_timed_out;
		default:
			return dtape_semaphore_wait_result_error;
	}
};

dtape_semaphore_wait_result_t dtape_semaphore_down(dtape_semaphore_t* semaphore) {
	return _dtape_semaphore_map_wait_result(semaphore_wait(semaphore->xnu_semaphore));
};

dtape_semaphore_wait_result_t dtape_semaphore_down_timeout_ms(dtape_semaphore_t* semaphore, uint32_t timeout_ms) {
	if (timeout_ms == 0) {
		return dtape_semaphore_wait_result_timed_out;
	}
	mach_timespec_t wait_time = {
		.tv_sec = timeout_ms / 1000u,
		.tv_nsec = (clock_res_t)((timeout_ms % 1000u) * 1000000u),
	};
	return _dtape_semaphore_map_wait_result(semaphore_timedwait(semaphore->xnu_semaphore, wait_time));
};

bool dtape_semaphore_down_simple(dtape_semaphore_t* semaphore) {
	switch (dtape_semaphore_down(semaphore)) {
		case dtape_semaphore_wait_result_ok:
			return true;
		case dtape_semaphore_wait_result_interrupted:
		case dtape_semaphore_wait_result_terminated:
			// An aborted wait ends without the count; a destroyed semaphore can
			// never be waited on again. Both mean the waiter must unwind.
			return false;
		default:
			panic("Failed to lower up-count of duct-taped XNU semaphore");
	}
};
