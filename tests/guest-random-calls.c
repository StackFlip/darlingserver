// Copyright (C) 2026 StackFlip
//
// Calls Mach routines in random order with random arguments: real and dead ports, extreme numbers, and bad pointers.
// Every process makes up to 40 calls, so that later calls meet the objects of earlier ones. The server must survive,
// and a process that does not end within 2.5 seconds hints at a call that is never answered.
// SEED in the environment is the first seed (default 1), ROUNDS the number of processes (default 1000).
// Writes to $HOME/Documents when it runs as an app: random-calls.txt gets a line per 100 processes and "done", and
// random-calls.last holds the calls of the current process, which names the cause when the server dies.
//
// Build like guest-wrong-ports.c.
#include <dlfcn.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static const struct { const char* name; const char* arguments; } calls[] = {
#define CALL(name, arguments) { name, arguments },
#include "mach-calls.inc"
#undef CALL
};
#define COUNT (sizeof(calls) / sizeof(*calls))

typedef int (*routine)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t);

// These would only end or stop the process before the other calls.
static const char* const left_out[] = { "mach_msg_server", "mach_msg_server_once", "mach_msg_server_importance", "clock_sleep",
	"task_suspend", "task_suspend2", "task_terminate", "thread_terminate", "thread_suspend" };

static uint64_t state;

static void interrupt(int signal) {}

static uint64_t next(uint64_t limit) {
	state ^= state << 13, state ^= state >> 7, state ^= state << 17;
	return (state >> 11) % limit;
}

static uint64_t number(void) {
	static const uint64_t special[] = { 0, 1, 2, 3, 8, 16, 0xfff, 0x1000, 0x4000, 0x7fffffff, 0x80000000, 0xfffffff0, 0xffffffff,
		0x7ffffffff000, 0x800000000000, INT64_MAX, 1ULL << 63, UINT64_MAX - 0xfff, UINT64_MAX };
	switch (next(4)) {
		case 0: return next(64);
		case 1: return (next(1ULL << 32) << 32) | next(1ULL << 32);
		default: return special[next(sizeof(special) / sizeof(*special))];
	}
}

static void calls_of_one_process(int log) {
	static uint64_t buffers[14][4096];
	mach_port_t ports[16] = { MACH_PORT_NULL, MACH_PORT_DEAD, mach_task_self(), mach_host_self(), mach_thread_self() };
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &ports[5]);
	mach_port_insert_right(mach_task_self(), ports[5], ports[5], MACH_MSG_TYPE_MAKE_SEND);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_PORT_SET, &ports[6]);
	semaphore_create(mach_task_self(), &ports[7], 0, 1);
	thread_create(mach_task_self(), &ports[8]);
	vm_address_t memory = 0;
	vm_allocate(mach_task_self(), &memory, 0x10000, VM_FLAGS_ANYWHERE);
	memory_object_size_t size = 0x10000;
	mach_make_memory_entry_64(mach_task_self(), &size, memory, 3, &ports[9], MACH_PORT_NULL);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &ports[10]);
	mach_port_mod_refs(mach_task_self(), ports[10], MACH_PORT_RIGHT_RECEIVE, -1); // a name that is gone
	clock_serv_t clock;
	if (host_get_clock_service(mach_host_self(), 0, &clock) == 0) ports[11] = clock;
	void* read_only = mmap(NULL, 0x4000, PROT_READ, MAP_ANON | MAP_PRIVATE, -1, 0);

	struct sigaction action = { .sa_handler = interrupt };
	sigaction(SIGALRM, &action, NULL);
	for (int n = 0; n < 40; n++) {
		const size_t chosen = next(COUNT);
		void* function = dlsym(RTLD_DEFAULT, calls[chosen].name);
		int skip = !function;
		for (size_t i = 0; i < sizeof(left_out) / sizeof(*left_out); i++) skip |= !strcmp(calls[chosen].name, left_out[i]);
		if (skip) continue;

		uint64_t values[14] = {0};
		for (int i = 0; calls[chosen].arguments[i]; i++) {
			const char kind = calls[chosen].arguments[i];
			if (kind == 'p' || (kind == 'i' && next(4) == 0)) {
				values[i] = i == 0 && next(2) ? ports[2 + next(3)] : ports[next(16)];
				if (i == 0 && values[i] == ports[5]) values[i] = ports[7]; // nobody answers a request to our own port
			} else if (kind == 'i') {
				values[i] = next(4) ? number() : memory + next(0x10000);
			} else if (next(20) == 0) {
				values[i] = next(2) ? (uint64_t)read_only : next(2) ? 0 : 0x1000;
			} else {
				for (int j = 0; j < 32; j++) ((uint32_t*)buffers[i])[j] = (uint32_t)(next(3) ? number() : ports[next(16)]);
				if (kind == 'n') *(uint32_t*)buffers[i] = (uint32_t)(next(3) ? next(1024) : number());
				values[i] = (uint64_t)buffers[i];
			}
		}
		char line[512];
		int length = snprintf(line, sizeof(line), "%s", calls[chosen].name);
		for (int i = 0; calls[chosen].arguments[i]; i++) length += snprintf(line + length, sizeof(line) - length, " %llx", values[i]);
		line[length++] = '\n';
		write(log, line, length);

		ualarm(20000, 0); // a call that waits is interrupted
		((routine)function)(values[0], values[1], values[2], values[3], values[4], values[5], values[6], values[7], values[8],
		    values[9], values[10], values[11], values[12], values[13]);
		// Keep one new port, if the call returned any.
		const mach_port_t returned = (mach_port_t)buffers[next(14)][0];
		mach_port_type_t type;
		if (returned && mach_port_type(mach_task_self(), returned, &type) == 0) ports[12 + next(4)] = returned;
	}
}

int main(void) {
	const char* home = getenv("HOME");
	const char* folder = home ? "/Documents" : "";
	char path[1024];
	if (home && snprintf(path, sizeof(path), "%s%s/random-calls.txt", home, folder) < (int)sizeof(path)) freopen(path, "a", stdout);
	snprintf(path, sizeof(path), "%s%s/random-calls.last", home ? home : ".", folder);
	const int log = open(path, O_CREAT | O_RDWR | O_APPEND, 0644);
	const int first = getenv("SEED") ? atoi(getenv("SEED")) : 1;
	const int rounds = getenv("ROUNDS") ? atoi(getenv("ROUNDS")) : 1000;
	int ended = 0, died = 0, waits = 0;

	for (int seed = first; seed < first + rounds; seed++) {
		ftruncate(log, 0);
		dprintf(log, "seed %d\n", seed);
		pid_t pid = fork();
		if (pid == 0) {
			state = seed * 0x9e3779b97f4a7c15ULL;
			calls_of_one_process(log);
			_exit(0);
		}
		int status = 0, waited = 0;
		while (waitpid(pid, &status, WNOHANG) == 0) {
			if (++waited == 2500) { kill(pid, SIGKILL); waitpid(pid, &status, 0); break; }
			usleep(1000);
		}
		if (waited == 2500) {
			static char written[65536];
			const ssize_t size = pread(log, written, sizeof(written) - 1, 0);
			written[size > 0 ? size - 1 : 0] = 0;
			const char* line = strrchr(written, '\n');
			printf("%d waits in %s\n", seed, line ? line + 1 : "?");
			waits++;
		} else if (status) died++; else ended++;
		if ((seed - first) % 100 == 99) { printf("%d: %d ended, %d died, %d waited\n", seed, ended, died, waits); fflush(stdout); }
	}
	puts("done");
	return 0;
}
