// Copyright (C) 2026 StackFlip
//
// Makes the server change the memory of threads that are interrupted by signals, of a process that is killed, and of a
// process that execs meanwhile. The server asks the target thread to do it, so each of these ends such a request early.
// Prints one line per check and "done" at the end, to $HOME/Documents/remote-memory.txt when it runs as an app.
//
// Build it like guest-kernel-calls.c.
#include <errno.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

kern_return_t mach_vm_allocate(vm_map_t, uint64_t*, uint64_t, int);
kern_return_t mach_vm_deallocate(vm_map_t, uint64_t, uint64_t);
kern_return_t mach_vm_protect(vm_map_t, uint64_t, uint64_t, boolean_t, vm_prot_t);

static volatile int stop;
static volatile int signals_handled;
static const char* program;

static void on_signal(int signal) { (void)signal; signals_handled++; }

struct counts { int ok, failed, last_error; };

static void change_memory(task_t task, struct counts* counts) {
	uint64_t address = 0;
	kern_return_t kr = mach_vm_allocate(task, &address, 4 * vm_page_size, VM_FLAGS_ANYWHERE);
	if (kr == KERN_SUCCESS) {
		// The guest's library refuses to protect the memory of another task.
		if (task == mach_task_self()) kr = mach_vm_protect(task, address, vm_page_size, FALSE, VM_PROT_READ);
		kern_return_t freed = mach_vm_deallocate(task, address, 4 * vm_page_size);
		if (kr == KERN_SUCCESS) kr = freed;
	}
	if (kr == KERN_SUCCESS) counts->ok++;
	else { counts->failed++; counts->last_error = kr; }
}

static void* change_own_memory(void* argument) {
	while (!stop) change_memory(mach_task_self(), argument);
	return NULL;
}

struct task_message { mach_msg_header_t header; mach_msg_body_t body; mach_msg_port_descriptor_t task; };

// The child finds the port to answer to in its bootstrap port, which it inherits.
static void child(void) {
	mach_port_t parent = MACH_PORT_NULL;
	task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &parent);
	struct task_message message = {
		.header = { .msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), .msgh_size = sizeof(message), .msgh_remote_port = parent },
		.body = { 1 },
		.task = { .name = mach_task_self(), .disposition = MACH_MSG_TYPE_COPY_SEND, .type = MACH_MSG_PORT_DESCRIPTOR },
	};
	mach_msg(&message.header, MACH_SEND_MSG, sizeof(message), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
}

struct remote { task_t task; struct counts counts; };

static void* change_remote_memory(void* argument) {
	struct remote* remote = argument;
	while (!stop) {
		change_memory(remote->task, &remote->counts);
		if (remote->counts.failed > 20) break;
	}
	return NULL;
}

static void check_remote(const char* name, int execs, mach_port_t port) {
	struct remote total = {0};
	int rounds = 0;
	for (; rounds < 20; rounds++) {
		int go[2];
		pipe(go);
		pid_t pid = fork();
		if (pid < 0) { printf("%-28s fork failed: %d\n", name, errno); return; }
		if (pid == 0) {
			char byte;
			child();
			if (execs) {
				read(go[0], &byte, 1);
				execl(program, program, "sleep", (char*)NULL);
				_exit(1);
			}
			for (;;) pause();
		}
		struct { struct task_message message; mach_msg_trailer_t trailer; } received;
		if (mach_msg(&received.message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(received), port, 10000, MACH_PORT_NULL) != KERN_SUCCESS) {
			printf("%-28s no task port from the child\n", name);
			kill(pid, SIGKILL);
			return;
		}
		mach_port_type_t type = 0;
		mach_port_type(mach_task_self(), received.message.task.name, &type);
		if (!(type & MACH_PORT_TYPE_SEND)) {
			printf("%-28s the child's task port is not a send right: name %x type %x bits %x id %d\n", name, received.message.task.name, type, received.message.header.msgh_bits, received.message.header.msgh_id);
			kill(pid, SIGKILL);
			return;
		}
		struct remote remote[3];
		pthread_t threads[3];
		memset(remote, 0, sizeof(remote));
		stop = 0;
		for (int i = 0; i < 3; i++) {
			remote[i].task = received.message.task.name;
			pthread_create(&threads[i], NULL, change_remote_memory, &remote[i]);
		}
		usleep(20000 + rounds * 1500);
		if (execs) { write(go[1], "x", 1); usleep(50000); }
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		usleep(50000);
		stop = 1;
		for (int i = 0; i < 3; i++) {
			pthread_join(threads[i], NULL);
			total.counts.ok += remote[i].counts.ok;
			total.counts.failed += remote[i].counts.failed;
			total.counts.last_error = remote[i].counts.last_error;
		}
		close(go[0]);
		close(go[1]);
	}
	printf("%-28s rounds %d ok %d failed %d last error %d\n", name, rounds, total.counts.ok, total.counts.failed, total.counts.last_error);
	fflush(stdout);
}

int main(int argc, char** argv) {
	program = argv[0];
	if (argc > 1 && !strcmp(argv[1], "sleep")) {
		sleep(30);
		return 0;
	}

	const char* home = getenv("HOME");
	char path[1024];
	if (home && snprintf(path, sizeof(path), "%s/Documents/remote-memory.txt", home) < (int)sizeof(path)) freopen(path, "w", stdout);

	struct sigaction action = { .sa_handler = on_signal, .sa_flags = SA_RESTART };
	sigaction(SIGUSR1, &action, NULL);
	struct counts own = {0};
	pthread_t thread;
	pthread_create(&thread, NULL, change_own_memory, &own);
	for (int i = 0; i < 2000; i++) { pthread_kill(thread, SIGUSR1); usleep(1000); }
	stop = 1;
	pthread_join(thread, NULL);
	printf("%-28s ok %d failed %d last error %d signals %d\n", "interrupted by signals", own.ok, own.failed, own.last_error, signals_handled);
	fflush(stdout);

	mach_port_t port, bootstrap;
	task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &bootstrap);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
	task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, port);
	check_remote("target killed", 0, port);
	check_remote("target execs, then killed", 1, port);
	task_set_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, bootstrap);

	puts("done");
	return 0;
}
