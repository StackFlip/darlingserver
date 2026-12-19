#include <assert.h>
#include <darlingserver/mach-profile.h>
#define MACH_SEND_MSG 1
#define MACH_RCV_MSG 2
#define MACH_RCV_TIMEOUT 256
#define MACH_MSG_TYPE_COPY_SEND 19
#define MACH_MSGH_BITS_COMPLEX 0x80000000U
#define MACH_MSG_SUCCESS 0
#define MACH_RCV_TIMED_OUT 42

static unsigned counts[DTAPE_MACH_BUCKETS];
static bool enabled;
bool dserver_profile_mach_msg(void) { return enabled; }
void dserver_count_mach_msg(enum dtape_mach_bucket bucket) { counts[bucket]++; }
#include "mach-profile.inc"

int main(void) {
	assert(!dtape_profile_mach_begin(MACH_SEND_MSG));
	assert(!counts[DTAPE_MACH_TOTAL]);
	enabled = true;
	assert(!dtape_profile_mach_begin(MACH_SEND_MSG | MACH_RCV_MSG));
	assert(counts[DTAPE_MACH_COMBINED] == 1);
	assert(dtape_profile_mach_begin(MACH_SEND_MSG));
	dtape_profile_mach_send(19, false);
	dtape_profile_mach_send(19 | 0x100, false);
	dtape_profile_mach_send(19, true);
	dtape_profile_mach_send(19 | MACH_MSGH_BITS_COMPLEX, false);
	assert(counts[DTAPE_MACH_COPY_SEND] == 1 && counts[DTAPE_MACH_KERNEL] == 1);
	assert(dtape_profile_mach_begin(MACH_RCV_MSG));
	dtape_profile_mach_receive(2, 0, 42, false);
	dtape_profile_mach_receive(258, 1, 42, false);
	dtape_profile_mach_receive(258, 0, 42, false);
	dtape_profile_mach_receive(2, 0, 0, false);
	dtape_profile_mach_receive(2, 0, 0, true);
	assert(counts[DTAPE_MACH_EMPTY_POLL] == 1 && counts[DTAPE_MACH_IMMEDIATE] == 1);
	assert(counts[DTAPE_MACH_COMPLEX] == 2);
}
