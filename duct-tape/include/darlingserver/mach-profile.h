#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum dtape_mach_bucket {
	DTAPE_MACH_TOTAL, DTAPE_MACH_EMPTY_POLL, DTAPE_MACH_COPY_SEND,
	DTAPE_MACH_IMMEDIATE, DTAPE_MACH_COMBINED, DTAPE_MACH_COMPLEX,
	DTAPE_MACH_KERNEL, DTAPE_MACH_BUCKETS
};

bool dserver_profile_mach_msg(void);
void dserver_count_mach_msg(enum dtape_mach_bucket bucket);

bool dtape_profile_mach_begin(uint32_t option);
void dtape_profile_mach_send(uint32_t bits, bool kernel);
void dtape_profile_mach_receive(uint32_t option, uint32_t timeout, int result, bool complex_message);

#ifdef __cplusplus
}
#endif
