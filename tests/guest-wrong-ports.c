// Copyright (C) 2026 StackFlip
//
// Calls every Mach routine with ports of the wrong kind and with meaningless other arguments, each in a process of its
// own. The server must answer all of them; when it dies, the last line names the call. Prints one line per call
// (the result, "died" with the signal, or "waits") and "done" at the end, to $HOME/Documents/wrong-ports.txt when it
// runs as an app. START in the environment skips that many calls.
//
// Build: generate-mach-calls.py <simulator SDK> <macOS SDK> > mach-calls.inc, then like guest-kernel-calls.c with
// -I <directory of mach-calls.inc>.
#include <dlfcn.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static const struct { const char* name; const char* arguments; } calls[] = {
#define CALL(name, arguments) { name, arguments },
#include "mach-calls.inc"
#undef CALL
};

typedef int (*routine)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t);

// These would only end or stop the test itself.
static const char* const left_out[] = { "mach_msg_server", "mach_msg_server_once", "mach_msg_server_importance", "clock_sleep" };

static int call(void* function, const char* arguments, mach_port_t port, uint64_t number) {
	static uint64_t buffers[14][4096];
	uint64_t values[14] = {0};
	for (int i = 0; arguments[i]; i++) {
		switch (arguments[i]) {
			case 'p': values[i] = port; break;
			case 'i': values[i] = number; break;
			case 'n': *(uint32_t*)buffers[i] = 16; values[i] = (uint64_t)buffers[i]; break;
			default: values[i] = (uint64_t)buffers[i]; break;
		}
	}
	return ((routine)function)(values[0], values[1], values[2], values[3], values[4], values[5], values[6], values[7],
	    values[8], values[9], values[10], values[11], values[12], values[13]);
}

int main(void) {
	const char* home = getenv("HOME");
	char path[1024];
	if (home && snprintf(path, sizeof(path), "%s/Documents/wrong-ports.txt", home) < (int)sizeof(path)) freopen(path, "a", stdout);
	const int start = getenv("START") ? atoi(getenv("START")) : 0;
	int index = 0;

	for (size_t i = 0; i < sizeof(calls) / sizeof(*calls); i++) {
		void* function = dlsym(RTLD_DEFAULT, calls[i].name);
		int skip = !function;
		for (size_t j = 0; j < sizeof(left_out) / sizeof(*left_out); j++) skip |= !strcmp(calls[i].name, left_out[j]);
		if (skip) continue;
		for (int variant = 0; variant < 4; variant++, index++) {
			if (index < start) continue;
			static const char* const names[] = { "host 0", "thread 1", "task 0", "task 1" };
			printf("%d %s(%s) ", index, calls[i].name, names[variant]);
			fflush(stdout);

			int answer[2];
			pipe(answer);
			pid_t pid = fork();
			if (pid == 0) {
				mach_port_t port = variant == 0 ? mach_host_self() : variant == 1 ? mach_thread_self() : mach_task_self();
				int result = call(function, calls[i].arguments, port, variant & 1);
				write(answer[1], &result, sizeof(result));
				_exit(0);
			}
			close(answer[1]);

			int status = 0, waited = 0;
			while (waitpid(pid, &status, WNOHANG) == 0) {
				if (++waited == 1000) { kill(pid, SIGKILL); waitpid(pid, &status, 0); break; }
				usleep(1000);
			}
			int result;
			if (waited == 1000) printf("waits\n");
			else if (read(answer[0], &result, sizeof(result)) == sizeof(result)) printf("%x\n", result);
			else printf("died %x\n", status);
			fflush(stdout);
			close(answer[0]);
		}
	}
	puts("done");
	return 0;
}
