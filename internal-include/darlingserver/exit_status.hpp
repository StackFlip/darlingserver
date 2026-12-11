#ifndef _DARLINGSERVER_EXIT_STATUS_HPP_
#define _DARLINGSERVER_EXIT_STATUS_HPP_

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <unistd.h>

#ifndef NOTE_EXIT
#define NOTE_EXIT        0x80000000U
#endif
#ifndef NOTE_FORK
#define NOTE_FORK        0x40000000U
#endif
#ifndef NOTE_EXEC
#define NOTE_EXEC        0x20000000U
#endif
#ifndef NOTE_REAP
#define NOTE_REAP        0x10000000U
#endif
#ifndef NOTE_SIGNAL
#define NOTE_SIGNAL      0x08000000U
#endif
#ifndef NOTE_EXITSTATUS
#define NOTE_EXITSTATUS  0x04000000U
#endif
#ifndef NOTE_EXIT_DETAIL
#define NOTE_EXIT_DETAIL 0x02000000U
#endif
#ifndef NOTE_PDATAMASK
#define NOTE_PDATAMASK   0x000fffffU
#endif

namespace Xsim {

struct ProcStatExitStatus {
	char state = '?';
	long exitCode = -1;
	bool valid = false;
};

inline bool parseProcStatExitCode(std::string_view sv, ProcStatExitStatus& out) {
	out = ProcStatExitStatus{};
	while (!sv.empty() && (sv.back() == '\n' || sv.back() == '\r' || sv.back() == ' ' || sv.back() == '\t')) {
		sv.remove_suffix(1);
	}
	const size_t rparen = sv.rfind(')');
	if (rparen == std::string_view::npos) {
		return false;
	}
	size_t stPos = rparen + 1;
	while (stPos < sv.size() && sv[stPos] == ' ') {
		++stPos;
	}
	if (stPos >= sv.size()) {
		return false;
	}
	const size_t lastSpace = sv.rfind(' ');
	if (lastSpace == std::string_view::npos || lastSpace <= stPos || lastSpace + 1 >= sv.size()) {
		return false;
	}
	const std::string_view tailView = sv.substr(lastSpace + 1);
	std::string tail(tailView);
	errno = 0;
	char* endPtr = nullptr;
	const long parsed = std::strtol(tail.c_str(), &endPtr, 10);
	if (errno != 0 || endPtr != tail.c_str() + tail.size()) {
		return false;
	}
	out.state = sv[stPos];
	out.exitCode = parsed;
	out.valid = true;
	return true;
}

inline ProcStatExitStatus readProcStatExitCode(pid_t pid) {
	ProcStatExitStatus status;
	if (pid <= 0) {
		return status;
	}
	const std::string statPath = "/proc/" + std::to_string(pid) + "/stat";
	const int statFd = ::open(statPath.c_str(), O_RDONLY | O_CLOEXEC);
	if (statFd < 0) {
		return status;
	}
	char statBuf[4096];
	size_t total = 0;
	while (total + 1 < sizeof(statBuf)) {
		const ssize_t n = ::read(statFd, statBuf + total, sizeof(statBuf) - 1 - total);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			::close(statFd);
			return status;
		}
		if (n == 0) {
			break;
		}
		total += static_cast<size_t>(n);
	}
	::close(statFd);
	statBuf[total] = '\0';
	(void)parseProcStatExitCode(std::string_view(statBuf, total), status);
	return status;
}

inline int linuxSignalToBsd(int linuxSig) {
	switch (linuxSig) {
		case 1: return 1;   // SIGHUP
		case 2: return 2;   // SIGINT
		case 3: return 3;   // SIGQUIT
		case 4: return 4;   // SIGILL
		case 5: return 5;   // SIGTRAP
		case 6: return 6;   // SIGABRT
		case 7: return 10;  // LINUX_SIGBUS -> BSD SIGBUS
		case 8: return 8;   // SIGFPE
		case 9: return 9;   // SIGKILL
		case 10: return 30; // LINUX_SIGUSR1 -> BSD SIGUSR1
		case 11: return 11; // SIGSEGV
		case 12: return 31; // LINUX_SIGUSR2 -> BSD SIGUSR2
		case 13: return 13; // SIGPIPE
		case 14: return 14; // SIGALRM
		case 15: return 15; // SIGTERM
		case 16: return 17; // LINUX_SIGSTKFLT -> BSD SIGSTOP (Darling convention)
		case 17: return 20; // LINUX_SIGCHLD -> BSD SIGCHLD
		case 18: return 19; // LINUX_SIGCONT -> BSD SIGCONT
		case 19: return 17; // LINUX_SIGSTOP -> BSD SIGSTOP
		case 20: return 18; // LINUX_SIGTSTP -> BSD SIGTSTP
		case 21: return 21; // SIGTTIN
		case 22: return 22; // SIGTTOU
		case 23: return 16; // LINUX_SIGURG -> BSD SIGURG
		case 24: return 24; // SIGXCPU
		case 25: return 25; // SIGXFSZ
		case 26: return 26; // SIGVTALRM
		case 27: return 27; // SIGPROF
		case 28: return 28; // SIGWINCH
		case 29: return 23; // LINUX_SIGIO -> BSD SIGIO
		case 31: return 12; // LINUX_SIGSYS -> BSD SIGSYS
		default: return 0;
	}
}

inline bool linuxProcExitStatusToBsdWaitStatus(char state, long exitCode, int& bsdStatus) {
	bsdStatus = 0;
	if ((state != 'Z' && state != 'X') || exitCode < 0 || exitCode > 0xffffL) {
		return false;
	}
	const unsigned int raw = static_cast<unsigned int>(exitCode);
	const unsigned int low7 = raw & 0x7fU;
	if (low7 == 0U) {
		bsdStatus = static_cast<int>(raw & 0xff00U);
		return true;
	}
	if (low7 == 0x7fU) {
		return false;
	}
	const int bsdSig = linuxSignalToBsd(static_cast<int>(low7));
	if (bsdSig <= 0) {
		return false;
	}
	bsdStatus = (bsdSig & 0x7f) | static_cast<int>(raw & 0x80U);
	return true;
}

inline void maskProcReadExitReply(
	uint32_t eventEvents,
	uint32_t savedFlags,
	int64_t eventData,
	uint32_t& replyFlags,
	int64_t& replyData
) {
	replyFlags = eventEvents & savedFlags;
	if ((eventEvents & NOTE_EXIT) != 0U) {
		if ((replyFlags & NOTE_EXITSTATUS) != 0U) {
			replyData = eventData & static_cast<int64_t>(NOTE_PDATAMASK);
		} else {
			replyData = 0;
		}
	} else {
		replyData = eventData;
	}
}

} // namespace Xsim

#endif // _DARLINGSERVER_EXIT_STATUS_HPP_
