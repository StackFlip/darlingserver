// A signal reaches EVFILT_SIGNAL once: when the server sends it, or when its handler runs if somebody else sent it.
#include <process_signal.hpp>

#include <cstdio>
#include <cstdlib>
#include <sys/wait.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static int reports[2];

static void handler(int, siginfo_t* info, void*) {
	// a program in a PID namespace below the server's sees sender 0
	const char report = Xsim::signalNeedsHandlerPublication(info->si_code, 0, info->si_pid) ? 'c' : 's';
	if (write(reports[1], &report, 1) != 1) {
		_exit(1);
	}
}

static char handled() {
	char report = 0;
	CHECK(read(reports[0], &report, 1) == 1);
	return report;
}

int main() {
	const int server = 100, other = 200, outside = 0;

	CHECK(Xsim::signalNeedsHandlerPublication(SI_USER, outside, server));
	CHECK(Xsim::signalNeedsHandlerPublication(SI_USER, other, server));
	CHECK(Xsim::signalNeedsHandlerPublication(SI_QUEUE, other, server));
	CHECK(!Xsim::signalNeedsHandlerPublication(SI_USER, server, server));
	CHECK(!Xsim::signalNeedsHandlerPublication(Xsim::serverSignalCode, outside, server));
	// signals to one thread are not reported, nor are faults
	CHECK(!Xsim::signalNeedsHandlerPublication(SI_TKILL, other, server));
	CHECK(!Xsim::signalNeedsHandlerPublication(SI_KERNEL, outside, server));

	// through the real system call
	CHECK(pipe(reports) == 0);
	struct sigaction action {};
	action.sa_sigaction = handler;
	action.sa_flags = SA_SIGINFO;
	CHECK(sigaction(SIGUSR1, &action, nullptr) == 0);
	const pid_t child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		alarm(10);
		for (;;) {
			pause();
		}
	}
	const int pidfd = static_cast<int>(syscall(SYS_pidfd_open, child, 0));
	CHECK(pidfd >= 0);
	int published = 0;
	auto publish = [&](int signal) { published += signal == 30; };
	// Two in a row, handled one by one: neither handler run may look like a signal from outside.
	for (int i = 0; i < 2; ++i) {
		CHECK(Xsim::sendProcessSignal(pidfd, 30, SIGUSR1, publish) == 0);
		CHECK(handled() == 's');
	}
	CHECK(published == 2);
	CHECK(kill(child, SIGUSR1) == 0);
	CHECK(handled() == 'c');
	// signal 0 only asks whether the process exists
	CHECK(Xsim::sendProcessSignal(pidfd, 0, 0, publish) == 0);
	CHECK(Xsim::sendProcessSignal(pidfd, 0, SIGKILL, publish) == 0);
	CHECK(waitpid(child, nullptr, 0) == child);
	CHECK(Xsim::sendProcessSignal(pidfd, 30, SIGUSR1, publish) == -3);
	CHECK(published == 2);
	puts("ok");
}
