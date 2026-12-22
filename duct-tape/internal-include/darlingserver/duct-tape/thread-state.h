#ifndef _DARLINGSERVER_DUCT_TAPE_THREAD_STATE_H_
#define _DARLINGSERVER_DUCT_TAPE_THREAD_STATE_H_

// The Mach thread state layouts, flavors and exception codes of a task are those of the architecture its program was built
// for. That is not always the server's: an emulator runs x86_64 programs on an arm64 host, or arm64 ones on an x86-64
// host. XNU's headers only define the ones of the architecture they are compiled for, so this adds the others.

#include <stdbool.h>
#include <stdint.h>

#include <mach/message.h>
#include <mach/machine.h>
#include <mach/thread_status.h>

#include <darlingserver/rpc.h>

#if __x86_64__ || __i386__
#include <mach/i386/exception.h>
#else
#include <mach/i386/_structs.h>

// from <mach/i386/thread_status.h>, which cannot be included together with the ARM one
#define x86_THREAD_STATE32 1
#define x86_FLOAT_STATE32 2
#define x86_THREAD_STATE64 4
#define x86_FLOAT_STATE64 5
#define x86_THREAD_STATE 7
#define x86_FLOAT_STATE 8
#define x86_DEBUG_STATE32 10
#define x86_DEBUG_STATE64 11
#define x86_DEBUG_STATE 12

typedef _STRUCT_X86_THREAD_STATE32 x86_thread_state32_t;
typedef _STRUCT_X86_THREAD_STATE64 x86_thread_state64_t;
typedef _STRUCT_X86_FLOAT_STATE32 x86_float_state32_t;
typedef _STRUCT_X86_FLOAT_STATE64 x86_float_state64_t;
typedef _STRUCT_X86_DEBUG_STATE32 x86_debug_state32_t;
typedef _STRUCT_X86_DEBUG_STATE64 x86_debug_state64_t;

typedef struct x86_state_hdr {
	uint32_t flavor;
	uint32_t count;
} x86_state_hdr_t;

typedef struct x86_thread_state {
	x86_state_hdr_t tsh;
	union {
		x86_thread_state32_t ts32;
		x86_thread_state64_t ts64;
	} uts;
} x86_thread_state_t;

typedef struct x86_float_state {
	x86_state_hdr_t fsh;
	union {
		x86_float_state32_t fs32;
		x86_float_state64_t fs64;
	} ufs;
} x86_float_state_t;

typedef struct x86_debug_state {
	x86_state_hdr_t dsh;
	union {
		x86_debug_state32_t ds32;
		x86_debug_state64_t ds64;
	} uds;
} x86_debug_state_t;

#define x86_THREAD_STATE32_COUNT ((mach_msg_type_number_t)(sizeof(x86_thread_state32_t) / sizeof(int)))
#define x86_THREAD_STATE64_COUNT ((mach_msg_type_number_t)(sizeof(x86_thread_state64_t) / sizeof(int)))
#define x86_THREAD_STATE_COUNT ((mach_msg_type_number_t)(sizeof(x86_thread_state_t) / sizeof(int)))
#define x86_FLOAT_STATE32_COUNT ((mach_msg_type_number_t)(sizeof(x86_float_state32_t) / sizeof(int)))
#define x86_FLOAT_STATE64_COUNT ((mach_msg_type_number_t)(sizeof(x86_float_state64_t) / sizeof(int)))
#define x86_FLOAT_STATE_COUNT ((mach_msg_type_number_t)(sizeof(x86_float_state_t) / sizeof(int)))
#define x86_DEBUG_STATE32_COUNT ((mach_msg_type_number_t)(sizeof(x86_debug_state32_t) / sizeof(int)))
#define x86_DEBUG_STATE64_COUNT ((mach_msg_type_number_t)(sizeof(x86_debug_state64_t) / sizeof(int)))
#define x86_DEBUG_STATE_COUNT ((mach_msg_type_number_t)(sizeof(x86_debug_state_t) / sizeof(int)))

// from <mach/i386/exception.h>
#define EXC_I386_INVOP 1
#define EXC_I386_SGL 1
#define EXC_I386_BPT 2
#define EXC_I386_ALIGNFLT 17
#endif

// The ARM names are DTAPE_ ones on every server, as the macros of <mach/arm/thread_status.h> are not all constants
#if __aarch64__
typedef arm_thread_state64_t dtape_arm64_thread_state_t;
typedef arm_neon_state64_t dtape_arm64_float_state_t;
typedef arm_debug_state64_t dtape_arm64_debug_state_t;
#else
typedef struct dtape_arm64_thread_state {
	uint64_t x[29];
	uint64_t fp, lr, sp, pc;
	uint32_t cpsr, flags;
} dtape_arm64_thread_state_t;

typedef struct dtape_arm64_float_state {
	_Alignas(16) uint64_t q[32][2];
	uint32_t fpsr, fpcr;
} dtape_arm64_float_state_t;

typedef struct dtape_arm64_debug_state {
	uint64_t bvr[16], bcr[16], wvr[16], wcr[16];
	uint64_t mdscr_el1;
} dtape_arm64_debug_state_t;
#endif

enum {
	DTAPE_ARM_THREAD_STATE = 1,
	DTAPE_ARM_THREAD_STATE64 = 6,
	DTAPE_ARM_DEBUG_STATE64 = 15,
	DTAPE_ARM_NEON_STATE64 = 17,
	DTAPE_ARM_THREAD_STATE64_COUNT = sizeof(dtape_arm64_thread_state_t) / sizeof(int),
	DTAPE_ARM_NEON_STATE64_COUNT = sizeof(dtape_arm64_float_state_t) / sizeof(int),
	DTAPE_ARM_DEBUG_STATE64_COUNT = sizeof(dtape_arm64_debug_state_t) / sizeof(int),
};

// from <mach/arm/exception.h>
enum {
	DTAPE_EXC_ARM_UNDEFINED = 1,
	DTAPE_EXC_ARM_BREAKPOINT = 1,
	DTAPE_EXC_ARM_DA_ALIGN = 0x101,
};

_Static_assert(sizeof(x86_thread_state64_t) == 168 && sizeof(x86_float_state64_t) == 524, "Mach x86_64 state layout");
_Static_assert(sizeof(x86_thread_state32_t) == 64 && sizeof(x86_float_state32_t) == 524, "Mach i386 state layout");
_Static_assert(sizeof(dtape_arm64_thread_state_t) == 272 && sizeof(dtape_arm64_float_state_t) == 528, "Mach ARM64 state layout");
_Static_assert(sizeof(dtape_arm64_debug_state_t) == 520, "Mach ARM64 debug state layout");
#if __aarch64__
_Static_assert(DTAPE_ARM_THREAD_STATE == ARM_THREAD_STATE && DTAPE_ARM_THREAD_STATE64 == ARM_THREAD_STATE64 &&
	DTAPE_ARM_DEBUG_STATE64 == ARM_DEBUG_STATE64 && DTAPE_ARM_NEON_STATE64 == ARM_NEON_STATE64, "Mach ARM flavors");
#endif

static inline bool dtape_architecture_is_x86(dserver_rpc_architecture_t architecture) {
	return architecture == dserver_rpc_architecture_x86_64 || architecture == dserver_rpc_architecture_i386;
}

// The architecture of the calling task, or the server's own outside a call
dserver_rpc_architecture_t dtape_current_architecture(void);

// Whether a task of this architecture may name this flavor for an exception port (XNU's VALID_THREAD_STATE_FLAVOR)
bool dtape_thread_state_flavor_is_valid(dserver_rpc_architecture_t architecture, int flavor);

// The first exception code of an alignment fault (SIGBUS), an undefined instruction (SIGILL), and a breakpoint or a
// single step (SIGTRAP; `software` for the breakpoint instruction)
int64_t dtape_alignment_fault_code(dserver_rpc_architecture_t architecture);
int64_t dtape_undefined_instruction_code(dserver_rpc_architecture_t architecture);
int64_t dtape_breakpoint_code(dserver_rpc_architecture_t architecture, bool software);

// The CPU a task of this architecture is told it runs on
void dtape_cpu_type(dserver_rpc_architecture_t architecture, cpu_type_t* type, cpu_subtype_t* subtype);

#endif // _DARLINGSERVER_DUCT_TAPE_THREAD_STATE_H_
