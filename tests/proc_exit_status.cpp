#include <darlingserver/exit_status.hpp>
#include <cassert>
#include <csignal>
#include <cstdio>
#include <poll.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void test_proc_stat_parsing() {
	Xsim::ProcStatExitStatus parsed{};
	assert(Xsim::parseProcStatExitCode(
		"1234 (weird (comm) name) Z 1 2 3 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 10752\n",
		parsed));
	assert(parsed.valid);
	assert(parsed.state == 'Z');
	assert(parsed.exitCode == 10752);

	int bsdStatus = -1;
	assert(Xsim::linuxProcExitStatusToBsdWaitStatus(parsed.state, parsed.exitCode, bsdStatus));
	assert(bsdStatus == 0x2a00);
	assert(WIFEXITED(bsdStatus) && WEXITSTATUS(bsdStatus) == 42);

	assert(!Xsim::linuxProcExitStatusToBsdWaitStatus('S', 0, bsdStatus));
	assert(!Xsim::linuxProcExitStatusToBsdWaitStatus('Z', -1, bsdStatus));
	assert(!Xsim::linuxProcExitStatusToBsdWaitStatus('Z', 0x7f, bsdStatus));
	assert(!Xsim::parseProcStatExitCode("1234 (truncated)", parsed));
}

static void test_live_zombie_status() {
	auto wait_zombie_and_read = [](void (*childFn)(), int& outBsdStatus) {
		const pid_t pid = ::fork();
		assert(pid >= 0);
		if (pid == 0) {
			childFn();
			_exit(1);
		}
		const int pidfd = static_cast<int>(::syscall(SYS_pidfd_open, pid, 0U));
		assert(pidfd >= 0);
		struct pollfd pfd { pidfd, POLLIN, 0 };
		assert(::poll(&pfd, 1, 2000) == 1);
		::close(pidfd);

		const Xsim::ProcStatExitStatus st = Xsim::readProcStatExitCode(pid);
		assert(st.valid);
		assert(st.state == 'Z');
		assert(Xsim::linuxProcExitStatusToBsdWaitStatus(st.state, st.exitCode, outBsdStatus));

		int waitSt = 0;
		assert(::waitpid(pid, &waitSt, 0) == pid);
	};

	int status = -1;
	wait_zombie_and_read([]() { _exit(0); }, status);
	assert(status == 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0);

	wait_zombie_and_read([]() { _exit(42); }, status);
	assert(status == 0x2a00 && WIFEXITED(status) && WEXITSTATUS(status) == 42);

	wait_zombie_and_read([]() { ::kill(::getpid(), SIGKILL); }, status);
	assert((status & 0x7f) == 9);

	wait_zombie_and_read([]() { ::kill(::getpid(), SIGUSR1); }, status);
	assert((status & 0x7f) == 30); // Linux SIGUSR1 (10) -> Darwin SIGUSR1 (30)
}

static void test_reply_masking() {
	uint32_t flags = 0;
	int64_t data = -1;

	Xsim::maskProcReadExitReply(
		NOTE_EXIT | NOTE_EXITSTATUS,
		NOTE_EXIT | NOTE_EXITSTATUS | NOTE_EXIT_DETAIL,
		0x2a00,
		flags,
		data
	);
	assert(flags == (NOTE_EXIT | NOTE_EXITSTATUS));
	assert((flags & NOTE_EXIT_DETAIL) == 0U);
	assert(data == 0x2a00);

	Xsim::maskProcReadExitReply(NOTE_EXIT | NOTE_EXITSTATUS, NOTE_EXIT, 0x2a00, flags, data);
	assert(flags == NOTE_EXIT);
	assert(data == 0);

	// Unknown status: NOTE_EXITSTATUS is omitted and data stays 0.
	Xsim::maskProcReadExitReply(NOTE_EXIT, NOTE_EXIT | NOTE_EXITSTATUS | NOTE_EXIT_DETAIL, 0x1234, flags, data);
	assert(flags == NOTE_EXIT);
	assert(data == 0);

	Xsim::maskProcReadExitReply(NOTE_FORK, NOTE_FORK | 1U, 777, flags, data);
	assert(flags == NOTE_FORK);
	assert(data == 777);
}

int main() {
	test_proc_stat_parsing();
	test_live_zombie_status();
	test_reply_masking();
	std::puts("PASS: darlingserver exit_status conversion and reply masking");
	return 0;
}
