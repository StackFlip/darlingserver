#pragma once

#include <stdint.h>
#include <stddef.h>

#define XSIM_DSERVER_CALLNUM_MACH_PORT_DEALLOCATE_BATCH 0x58530013U
#define XSIM_PORT_BATCH_MAX 256U

// The wire payload follows dserver_rpc_callhdr_t. Send just count names.
typedef struct {
	uint32_t count;
	uint32_t names[XSIM_PORT_BATCH_MAX];
} xsim_port_batch_t;

static inline size_t xsim_port_batch_size(uint32_t count)
{
	if (!count || count > XSIM_PORT_BATCH_MAX)
		return 0;
	return offsetof(xsim_port_batch_t, names) + count * sizeof(uint32_t);
}

static inline int xsim_port_batch_valid(const void* payload, size_t length)
{
	uint32_t count;
	if (length < sizeof(count))
		return 0;
	__builtin_memcpy(&count, payload, sizeof(count));
	return xsim_port_batch_size(count) == length;
}
