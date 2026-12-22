// The thread state, exception code and CPU type code of duct-tape/src/thread.c and thread-state.c, for tasks of every
// architecture on one server: an emulator gives the server tasks of an architecture other than its own.
// Built by tests/task-architecture-state.sh, which cuts the functions out of thread.c.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <darlingserver/duct-tape/thread-state.h>

static int failures;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL: "); printf(__VA_ARGS__); printf(" (%s, line %d)\n", #c, __LINE__); failures++; } } while (0)

#define KERN_SUCCESS 0
#define KERN_INVALID_ADDRESS 1
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define KERN_NOT_SUPPORTED 46
#define FALSE 0
#define EXC_BAD_ACCESS 1
#define EXC_BAD_INSTRUCTION 2
#define EXC_ARITHMETIC 3
#define EXC_SOFTWARE 5
#define EXC_BREAKPOINT 6
#define EXC_SOFT_SIGNAL 0x10003
#undef EXCEPTION_CODE_MAX
#define EXCEPTION_CODE_MAX 2
#define LINUX_ENOSYS 38
#define LINUX_EFAULT 14
#define LINUX_SI_USER 0
#define LINUX_SI_KERNEL 0x80
#define LINUX_TRAP_HWBKPT 4
#define LINUX_SIGSEGV 11
#define LINUX_SIGBUS 7
#define LINUX_SIGILL 4
#define LINUX_SIGFPE 8
#define LINUX_SIGTRAP 5

typedef int kern_return_t;
typedef uint32_t* thread_state_t;
typedef int64_t mach_exception_data_type_t;
typedef struct thread { int unused; }* thread_t;
typedef struct dtape_task { dserver_rpc_architecture_t architecture; bool has_sigexc; } dtape_task_t;

// as in duct-tape/internal-include/darlingserver/duct-tape/thread.h
typedef struct dtape_thread_user_state {
	union {
		struct { x86_thread_state_t thread_state; x86_float_state_t float_state; };
		struct { dtape_arm64_thread_state_t arm_thread_state; dtape_arm64_float_state_t arm_float_state; };
	};
} dtape_thread_user_state_t;
typedef struct dtape_thread {
	dtape_thread_user_state_t* user_states;
	dtape_thread_user_state_t default_state;
	struct thread xnu_thread;
	bool processing_signal;
	void* context;
} dtape_thread_t;
#define LIST_FIRST(head) (*(head))

static dtape_task_t task;
static dtape_thread_t thread = { .user_states = &thread.default_state };
static dtape_task_t* dtape_task_for_thread(dtape_thread_t* t) { (void)t; return &task; }
static dtape_thread_t* dtape_thread_for_xnu_thread(thread_t t) { (void)t; return &thread; }
static thread_t current_thread(void) { return &thread.xnu_thread; }

static int copy_limit = 1000; // copies that succeed before one faults
static int copyin(uintptr_t user, void* kernel, size_t size) {
	if (copy_limit-- <= 0) return 14;
	memcpy(kernel, (const void*)user, size);
	return 0;
}
static int copyout(const void* kernel, uintptr_t user, size_t size) {
	if (copy_limit-- <= 0) return 14;
	memcpy((void*)user, kernel, size);
	return 0;
}

static int raised_exception;
static int64_t raised_codes[2];
static int exception_triage_thread(int exception, mach_exception_data_type_t* codes, int count, thread_t t) {
	(void)count; (void)t;
	raised_exception = exception;
	memcpy(raised_codes, codes, sizeof(raised_codes));
	return 0;
}
static void bsd_exception(int exception, mach_exception_data_type_t* codes, int count) {
	exception_triage_thread(exception, codes, count, NULL);
}
static void set_pending_signal(void* context, int signal) { (void)context; (void)signal; }
static const struct { void (*thread_set_pending_signal)(void*, int); } hooks = { set_pending_signal };
static const typeof(hooks)* dtape_hooks = &hooks;
#define dtape_log_debug(...) ((void)0)
#define dtape_log_error(...) ((void)0)
#define dtape_stub(...) ((void)0)

static kern_return_t thread_set_state_internal(thread_t, int, thread_state_t, mach_msg_type_number_t);
kern_return_t thread_get_state_internal(thread_t, int, thread_state_t, mach_msg_type_number_t*, boolean_t);
static kern_return_t thread_set_state(thread_t t, int flavor, thread_state_t state, mach_msg_type_number_t count) {
	return thread_set_state_internal(t, flavor, state, count);
}
static kern_return_t thread_get_state(thread_t t, int flavor, thread_state_t state, mach_msg_type_number_t* count) {
	return thread_get_state_internal(t, flavor, state, count, FALSE);
}

#include FUNCTIONS_INC

static unsigned char* filled(size_t size, unsigned seed) {
	unsigned char* bytes = malloc(size); // the exact size, for the address sanitizer
	for (size_t i = 0; i < size; i++) bytes[i] = (unsigned char)(i * 7 + seed);
	return bytes;
}

static const struct layout {
	const char* name;
	dserver_rpc_architecture_t architecture;
	int thread_flavor, float_flavor;
	size_t thread_size, float_size;
	int alignment, undefined, breakpoint, step;
	int cpu_type;
} layouts[] = {
	{ "x86_64", dserver_rpc_architecture_x86_64, 4, 5, 168, 524, 17, 1, 2, 1, 7 },
	{ "i386", dserver_rpc_architecture_i386, 1, 2, 64, 524, 17, 1, 2, 1, 7 },
	{ "arm64", dserver_rpc_architecture_arm64, 6, 17, 272, 528, 0x101, 1, 1, 1, 0x0100000c },
};

// a signal handler's buffers go to the server and come back whole, and the Mach calls see the same registers
static void test_transfer(const struct layout* l) {
	unsigned char* t = filled(l->thread_size, 1);
	unsigned char* f = filled(l->float_size, 2);
	unsigned char* t_back = calloc(1, l->thread_size);
	unsigned char* f_back = calloc(1, l->float_size);
	uint32_t state[200];

	memset(&thread.default_state, 0, sizeof(thread.default_state));
	CHECK(dtape_thread_load_state_from_user(&thread, (uintptr_t)t, (uintptr_t)f) == 0, "%s: load", l->name);
	mach_msg_type_number_t count = l->thread_size / 4;
	CHECK(thread_get_state(current_thread(), l->thread_flavor, state, &count) == KERN_SUCCESS && count == l->thread_size / 4 &&
		memcmp(state, t, l->thread_size) == 0, "%s: thread_get_state of the loaded registers", l->name);
	count = l->float_size / 4;
	CHECK(thread_get_state(current_thread(), l->float_flavor, state, &count) == KERN_SUCCESS && count == l->float_size / 4 &&
		memcmp(state, f, l->float_size) == 0, "%s: thread_get_state of the loaded vector registers", l->name);
	CHECK(dtape_thread_save_state_to_user(&thread, (uintptr_t)t_back, (uintptr_t)f_back) == 0, "%s: save", l->name);
	CHECK(memcmp(t, t_back, l->thread_size) == 0 && memcmp(f, f_back, l->float_size) == 0, "%s: round trip", l->name);

	count = l->thread_size / 4 - 1;
	CHECK(thread_get_state(current_thread(), l->thread_flavor, state, &count) == KERN_INVALID_ARGUMENT, "%s: short buffer", l->name);
	CHECK(thread_set_state(current_thread(), l->thread_flavor, state, l->thread_size / 4 - 1) == KERN_INVALID_ARGUMENT,
		"%s: short state", l->name);
	for (int copies = 0; copies < 2; copies++) {
		copy_limit = copies;
		CHECK(dtape_thread_load_state_from_user(&thread, (uintptr_t)t, (uintptr_t)f) == -LINUX_EFAULT, "%s: load fault", l->name);
		copy_limit = copies;
		CHECK(dtape_thread_save_state_to_user(&thread, (uintptr_t)t_back, (uintptr_t)f_back) == -LINUX_EFAULT, "%s: save fault", l->name);
	}
	copy_limit = 1000;
	free(t); free(f); free(t_back); free(f_back);
}

// the flavors of one architecture are not those of a task of the other
static void test_foreign_flavors(void) {
	uint32_t state[200] = { 0 };
	mach_msg_type_number_t count = 200;
	task.architecture = dserver_rpc_architecture_x86_64;
	CHECK(thread_get_state(current_thread(), 17, state, &count) == KERN_INVALID_ARGUMENT, "ARM_NEON_STATE64 of an x86_64 task");
	CHECK(thread_set_state(current_thread(), 1, state, 200) == KERN_INVALID_ARGUMENT, "x86_THREAD_STATE32 of an x86_64 task");
	task.architecture = dserver_rpc_architecture_arm64;
	count = 200;
	CHECK(thread_get_state(current_thread(), 4, state, &count) == KERN_INVALID_ARGUMENT, "x86_THREAD_STATE64 of an ARM64 task");
	task.architecture = dserver_rpc_architecture_invalid;
	CHECK(thread_get_state(current_thread(), 4, state, &count) == KERN_FAILURE, "a task without an architecture");
	CHECK(dtape_thread_load_state_from_user(&thread, (uintptr_t)state, (uintptr_t)state) == -LINUX_ENOSYS, "load without an architecture");
}

// x86_THREAD_STATE names its layout itself
static void test_combined_state(void) {
	x86_thread_state_t state = { .tsh = { x86_THREAD_STATE64, x86_THREAD_STATE64_COUNT } }, back;
	state.uts.ts64.rip = 0x1234;
	mach_msg_type_number_t count = x86_THREAD_STATE_COUNT;
	task.architecture = dserver_rpc_architecture_x86_64;
	CHECK(thread_set_state(current_thread(), x86_THREAD_STATE, (thread_state_t)&state, count) == KERN_SUCCESS, "set x86_THREAD_STATE");
	CHECK(thread_get_state(current_thread(), x86_THREAD_STATE, (thread_state_t)&back, &count) == KERN_SUCCESS &&
		back.tsh.flavor == x86_THREAD_STATE64 && back.uts.ts64.rip == 0x1234, "get x86_THREAD_STATE");
	task.architecture = dserver_rpc_architecture_i386;
	CHECK(thread_set_state(current_thread(), x86_THREAD_STATE, (thread_state_t)&state, count) == KERN_INVALID_ARGUMENT,
		"a 64-bit x86_THREAD_STATE for an i386 task");
}

static void check_fault(const struct layout* l, int signal, int code, int exception, int64_t expected) {
	raised_exception = 0;
	dtape_thread_process_signal(&thread, 0, signal, code, 0);
	CHECK(raised_exception == exception && raised_codes[0] == expected, "%s: signal %d gives exception %d, code %#llx, want %#llx",
		l->name, signal, raised_exception, (unsigned long long)raised_codes[0], (unsigned long long)expected);
}

int main(void) {
	for (size_t i = 0; i < sizeof(layouts) / sizeof(layouts[0]); i++) {
		const struct layout* l = &layouts[i];
		task.architecture = l->architecture;
		test_transfer(l);
		check_fault(l, LINUX_SIGBUS, 1, EXC_BAD_ACCESS, l->alignment);
		check_fault(l, LINUX_SIGILL, 1, EXC_BAD_INSTRUCTION, l->undefined);
		check_fault(l, LINUX_SIGTRAP, LINUX_SI_KERNEL, EXC_BREAKPOINT, l->breakpoint);
		check_fault(l, LINUX_SIGTRAP, 2, EXC_BREAKPOINT, l->step);
		cpu_type_t type;
		cpu_subtype_t subtype;
		dtape_cpu_type(l->architecture, &type, &subtype);
		CHECK(type == l->cpu_type && subtype == (l->cpu_type == 7 ? 3 : 0), "%s: CPU type %#x, subtype %d", l->name, type, subtype);
		CHECK(dtape_thread_state_flavor_is_valid(l->architecture, l->thread_flavor), "%s: thread flavor", l->name);
		CHECK(!dtape_thread_state_flavor_is_valid(l->architecture, 0) && !dtape_thread_state_flavor_is_valid(l->architecture, -1) &&
			!dtape_thread_state_flavor_is_valid(l->architecture, 28), "%s: no such flavor", l->name);
	}
	// THREAD_STATE_NONE: what a handler that wants no state asks for
	CHECK(dtape_thread_state_flavor_is_valid(dserver_rpc_architecture_x86_64, 13), "x86 THREAD_STATE_NONE");
	CHECK(!dtape_thread_state_flavor_is_valid(dserver_rpc_architecture_arm64, 13), "x86 THREAD_STATE_NONE for ARM64");
	CHECK(dtape_thread_state_flavor_is_valid(dserver_rpc_architecture_arm64, 5), "ARM THREAD_STATE_NONE");
	CHECK(!dtape_thread_state_flavor_is_valid(dserver_rpc_architecture_x86_64, 27), "ARM_PAGEIN_STATE for x86_64");
	test_foreign_flavors();
	test_combined_state();
	if (failures == 0)
		puts("PASS: thread states, exception codes and CPU types follow the task's architecture");
	return failures != 0;
}
