#pragma once

#include <darlingserver/mach-sq.h>

// Signing workers run outside XNU microthreads. Serialize the initial snapshot
// and each update without taking a task lock or sleeping under a thread lock.
// No calls or yields are allowed while holding the publication lock.
typedef struct {
	bool publishing;
	dsq_s_header_t* header;
	uint32_t thread_state_dirty;
	uint32_t thread_death_gen;
	uint32_t cs_state_gen;
	uint32_t sandbox_state_gen, sandbox_epoch;
} dtape_sq_state_t;

static inline void sq_state_lock(dtape_sq_state_t* state)
{
	while (__atomic_test_and_set(&state->publishing, __ATOMIC_ACQUIRE)) {}
}

static inline void sq_state_publish(dtape_sq_state_t* state)
{
	dsq_s_header_t* header = state->header;
	if (header) {
		__atomic_store_n(&header->sandbox_state_gen, state->sandbox_state_gen, __ATOMIC_RELEASE);
		__atomic_store_n(&header->thread_state_dirty, state->thread_state_dirty, __ATOMIC_RELEASE);
		__atomic_store_n(&header->thread_death_gen, state->thread_death_gen, __ATOMIC_RELEASE);
		__atomic_store_n(&header->cs_state_gen, state->cs_state_gen, __ATOMIC_RELEASE);
	}
	__atomic_clear(&state->publishing, __ATOMIC_RELEASE);
}

static inline void sq_state_attach(dtape_sq_state_t* state, dsq_s_header_t* header)
{
	sq_state_lock(state);
	state->header = header;
	sq_state_publish(state);
	if (header)
		__atomic_fetch_or(&header->flags, DSQ_FLAG_TASK_STATE, __ATOMIC_RELEASE);
}

static inline void sq_state_sandbox(dtape_sq_state_t* state, bool unconfined, bool tracing)
{
	sq_state_lock(state);
	state->sandbox_state_gen = 0;
	if (unconfined && !tracing && state->sandbox_epoch != UINT32_MAX)
		state->sandbox_state_gen = ++state->sandbox_epoch;
	sq_state_publish(state);
}

static inline void sq_state_frame(dtape_sq_state_t* state, bool entering)
{
	sq_state_lock(state);
	if (entering)
		++state->thread_state_dirty;
	else
		--state->thread_state_dirty;
	sq_state_publish(state);
}

static inline void sq_state_latch(dtape_sq_state_t* state)
{
	sq_state_lock(state);
	state->thread_state_dirty |= 0x80000000u;
	sq_state_publish(state);
}

static inline void sq_state_dying(dtape_sq_state_t* state)
{
	sq_state_lock(state);
	++state->thread_death_gen;
	sq_state_publish(state);
}

static inline void sq_state_signing_changed(dtape_sq_state_t* state)
{
	sq_state_lock(state);
	++state->cs_state_gen;
	sq_state_publish(state);
}
