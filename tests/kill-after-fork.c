// Signals a child as soon as fork() returns, and lets a parent exit as soon as fork() returns
// (tests/kill-after-fork.sh). Prints one line:
//   kill-after-fork rounds <n> refused <signals the child did not get> errno <first errno> orphans <refused orphans>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static int refused(int sig, int *error) {
	pid_t child = fork();
	if (child < 0)
		exit(2);
	if (child == 0)
		for (;;)
			pause();
	int failed = kill(child, sig) != 0;
	if (failed) {
		if (!*error)
			*error = errno;
		// Until the server knows the child completely; then it must work.
		for (int i = 0; i < 1000 && kill(child, SIGKILL) != 0; i++)
			usleep(10000);
	}
	int status = 0;
	if (waitpid(child, &status, 0) != child)
		exit(2);
	return failed || !WIFSIGNALED(status) || WTERMSIG(status) != sig;
}

// The parent of the process that answers is gone at once, as with a daemon. The process must still be able to
// signal, here itself with signal 0.
static int orphan_refused(void) {
	int answer[2];
	if (pipe(answer) != 0)
		exit(2);
	pid_t parent = fork();
	if (parent < 0)
		exit(2);
	if (parent == 0) {
		if (fork() != 0)
			_exit(0);
		usleep(50000);
		char result = kill(getpid(), 0) == 0 ? 'y' : 'n';
		write(answer[1], &result, 1);
		_exit(0);
	}
	close(answer[1]);
	char result = 'n';
	ssize_t got = read(answer[0], &result, 1);
	close(answer[0]);
	waitpid(parent, NULL, 0);
	return got != 1 || result != 'y';
}

int main(int argc, char **argv) {
	int rounds = argc > 1 ? atoi(argv[1]) : 100, bad = 0, error = 0, orphans = 0;
	alarm(120);
	for (int i = 0; i < rounds; i++) {
		bad += refused(i % 2 ? SIGKILL : SIGTERM, &error);
		orphans += orphan_refused();
	}
	printf("kill-after-fork rounds %d refused %d errno %d orphans %d\n", rounds, bad, error, orphans);
	return bad || orphans;
}
