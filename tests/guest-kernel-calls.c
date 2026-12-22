// Copyright (C) 2026 StackFlip
//
// Makes Mach calls that the server answers with an error, or accepts without doing anything. Each one used to end
// the server, and with it every process in the container. Prints one line per call and "done" at the end, to
// $HOME/Documents/kernel-calls.txt when it runs as an app.
//
// Build it for the guest, for example for an iOS simulator, and put it in an app bundle:
//   clang -target x86_64-apple-ios17.0-simulator -isysroot <iPhoneSimulator.sdk> -fuse-ld=lld -Wl,-adhoc_codesign \
//     -o KernelCalls.app/KernelCalls tests/guest-kernel-calls.c
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// The simulator SDK leaves out these headers.
kern_return_t mach_vm_region(vm_map_t, uint64_t*, uint64_t*, vm_region_flavor_t, vm_region_info_t, mach_msg_type_number_t*, mach_port_t*);
kern_return_t mach_vm_page_query(vm_map_t, uint64_t, int*, int*);
kern_return_t mach_vm_page_info(vm_map_t, uint64_t, vm_page_info_flavor_t, vm_page_info_t, mach_msg_type_number_t*);
kern_return_t mach_vm_inherit(vm_map_t, uint64_t, uint64_t, vm_inherit_t);
kern_return_t mach_vm_behavior_set(vm_map_t, uint64_t, uint64_t, vm_behavior_t);

#define TRY(call) do { kern_return_t kr = (call); printf("%-28.*s %d\n", (int)strcspn(#call, "("), #call, kr); fflush(stdout); } while (0)

static volatile int terminate_returned;

static void* ends_itself(void* unused) {
	thread_terminate(mach_thread_self());
	terminate_returned = 1;
	return unused;
}

static void* sleeps(void* unused) {
	for (;;) pause();
	return unused;
}

static void ignore_signal(int signal) { (void)signal; }

int main(void) {
	signal(SIGUSR1, ignore_signal);
	const char* home = getenv("HOME");
	char path[1024];
	if (home && snprintf(path, sizeof(path), "%s/Documents/kernel-calls.txt", home) < (int)sizeof(path)) freopen(path, "w", stdout);

	task_t self = mach_task_self();
	vm_address_t page = 0;
	integer_t info[256];
	mach_msg_type_number_t count = 256;

	if (vm_allocate(self, &page, vm_page_size, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) return 1;

	TRY(task_info(self, 9999, info, &count));
	TRY(task_set_info(self, TASK_BASIC_INFO, info, TASK_BASIC_INFO_COUNT));
	task_purgable_info_t purgable;
	TRY(task_purgable_info(self, &purgable));
	TRY(task_terminate(self));

	uint64_t address = page, size = 0;
	mach_port_t object = MACH_PORT_NULL;
	count = 256;
	TRY(mach_vm_region(self, &address, &size, 9999, info, &count, &object));
	int disposition = 0, references = 0;
	TRY(mach_vm_page_query(self, page, &disposition, &references));
	count = VM_PAGE_INFO_BASIC_COUNT;
	TRY(mach_vm_page_info(self, page, VM_PAGE_INFO_BASIC, info, &count));
	TRY(mach_vm_inherit(self, page, vm_page_size, VM_INHERIT_COPY));
	TRY(mach_vm_inherit(self, page, vm_page_size, VM_INHERIT_NONE));
	TRY(mach_vm_behavior_set(self, page, vm_page_size, VM_BEHAVIOR_WILLNEED));
	vm_machine_attribute_val_t value = MATTR_VAL_CACHE_FLUSH;
	TRY(vm_machine_attribute(self, page, vm_page_size, MATTR_CACHE, &value));

	thread_act_t thread = MACH_PORT_NULL;
	TRY(thread_create(self, &thread));
	TRY(thread_wire(mach_host_self(), mach_thread_self(), TRUE));

	// A thread that ends itself never gets an answer; its process goes on.
	pthread_t ending, sleeping;
	pthread_create(&ending, NULL, ends_itself, NULL);
	pthread_create(&sleeping, NULL, sleeps, NULL);
	sleep(1);
	TRY(thread_abort(pthread_mach_thread_np(ending)));
	TRY(thread_terminate(pthread_mach_thread_np(sleeping)));
	pthread_kill(ending, SIGUSR1);
	sleep(1);
	printf("%-28s %d\n", "thread_terminate returned", terminate_returned);

	puts("done");
	return 0;
}
