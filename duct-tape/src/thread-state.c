// What depends on the architecture of a task and not on the server's (thread-state.h)

#include <darlingserver/duct-tape/thread-state.h>

bool dtape_thread_state_flavor_is_valid(dserver_rpc_architecture_t architecture, int flavor) {
	if (dtape_architecture_is_x86(architecture)) {
		// <mach/i386/thread_status.h>: 14 and 15 are the kernel's own; 13 is THREAD_STATE_NONE
		return (flavor >= 1 && flavor <= 13) || (flavor >= 16 && flavor <= 25);
	}

	// <mach/arm/thread_status.h>: 5 is THREAD_STATE_NONE, 8 a legacy marker, 27 ARM_PAGEIN_STATE
	return (flavor >= 1 && flavor <= 7) || flavor == 9 || (flavor >= 14 && flavor <= 17) || flavor == 27;
}

int64_t dtape_alignment_fault_code(dserver_rpc_architecture_t architecture) {
	return dtape_architecture_is_x86(architecture) ? EXC_I386_ALIGNFLT : DTAPE_EXC_ARM_DA_ALIGN;
}

int64_t dtape_undefined_instruction_code(dserver_rpc_architecture_t architecture) {
	return dtape_architecture_is_x86(architecture) ? EXC_I386_INVOP : DTAPE_EXC_ARM_UNDEFINED;
}

int64_t dtape_breakpoint_code(dserver_rpc_architecture_t architecture, bool software) {
	if (dtape_architecture_is_x86(architecture)) {
		return software ? EXC_I386_BPT : EXC_I386_SGL;
	}
	return DTAPE_EXC_ARM_BREAKPOINT;
}

void dtape_cpu_type(dserver_rpc_architecture_t architecture, cpu_type_t* type, cpu_subtype_t* subtype) {
	if (dtape_architecture_is_x86(architecture)) {
		*type = CPU_TYPE_X86;
		*subtype = architecture == dserver_rpc_architecture_x86_64 ? CPU_SUBTYPE_X86_64_ALL : CPU_SUBTYPE_I386_ALL;
	} else {
		*type = CPU_TYPE_ARM64;
		*subtype = CPU_SUBTYPE_ARM64_ALL;
	}
}
