#include <darlingserver/duct-tape/condvar.h>
#include <darlingserver/duct-tape/thread.h>
#include <darlingserver/duct-tape/hooks.internal.h>

// an extremely unoptimized (and honestly, half-assed) implementation of condition variables for duct-taped code

void dtape_condvar_init(dtape_condvar_t* condvar) {
	libsimple_lock_init(&condvar->queue_lock);
	TAILQ_INIT(&condvar->queue_head);
};

void dtape_condvar_signal(dtape_condvar_t* condvar, size_t count) {
	libsimple_lock_lock(&condvar->queue_lock);
	while (count > 0) {
		dtape_mutex_link_t* waiter = TAILQ_FIRST(&condvar->queue_head);
		if (!waiter) {
			break;
		}

		TAILQ_REMOVE(&condvar->queue_head, waiter, link);
		waiter->queued = false;
		dtape_hooks->thread_resume(waiter->thread_context);

		--count;
	}
	libsimple_lock_unlock(&condvar->queue_lock);
};

void dtape_condvar_wait(dtape_condvar_t* condvar, dtape_mutex_t* mutex) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(current_thread());
	dtape_mutex_link_t waiter = {
		.thread_context = thread->context,
		.queued = false,
	};

	libsimple_lock_lock(&condvar->queue_lock);

	// unlocking the mutex here is safe;
	// we can't be signaled until we drop the queue lock,
	// which we only do once we actually suspend ourselves,
	// so there's no chance for us to miss a wakeup here.
	dtape_mutex_unlock(mutex);

	// add ourselves to the wait queue
	TAILQ_INSERT_TAIL(&condvar->queue_head, &waiter, link);
	waiter.queued = true;

	// now let's suspend ourselves to wait;
	// this also drops the queue lock.
	dtape_hooks->thread_suspend(thread->context, NULL, NULL, &condvar->queue_lock);

	// An interrupt may resume us before signal removes this stack-local link.
	// Unlink under the same lock before the waiter goes out of scope.
	libsimple_lock_lock(&condvar->queue_lock);
	if (waiter.queued) {
		TAILQ_REMOVE(&condvar->queue_head, &waiter, link);
		waiter.queued = false;
	}
	libsimple_lock_unlock(&condvar->queue_lock);

	// we've been awoken; reacquire the mutex
	dtape_mutex_lock(mutex);
};
