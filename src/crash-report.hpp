/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

// What the server writes when it crashes. Included by logging.cpp, and by tests/crash-report.sh.
#ifndef _DARLINGSERVER_CRASH_REPORT_HPP_
#define _DARLINGSERVER_CRASH_REPORT_HPP_

#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <execinfo.h>
#include <sys/uio.h>
#include <ucontext.h>
#include <unistd.h>

static volatile sig_atomic_t gCrashLogFd = -1;

extern "C" char __executable_start, etext;
#define CRASH_STACK_WORDS 256

static void writeAll(int fd, const char* data, size_t len) {
	size_t off = 0;
	while (off < len) {
		ssize_t n = ::write(fd, data + off, len - off);
		if (n <= 0) {
			break;
		}
		off += static_cast<size_t>(n);
	}
}

static void writeLiteral(int fd, const char* s) {
	if (!s) {
		return;
	}
	size_t len = 0;
	while (s[len] != '\0') {
		++len;
	}
	writeAll(fd, s, len);
}

static void writeHex(int fd, uintptr_t v) {
	char buf[sizeof(uintptr_t) * 2];
	size_t idx = sizeof(buf);
	if (v == 0) {
		writeAll(fd, "0", 1);
		return;
	}
	while (v != 0 && idx > 0) {
		unsigned nib = static_cast<unsigned>(v & 0xfU);
		buf[--idx] = static_cast<char>(nib < 10 ? ('0' + nib) : ('a' + (nib - 10)));
		v >>= 4;
	}
	writeAll(fd, buf + idx, sizeof(buf) - idx);
}

static void writeDec(int fd, int v) {
	char buf[32];
	size_t idx = sizeof(buf);
	unsigned int u = (v < 0) ? (0U - static_cast<unsigned int>(v)) : static_cast<unsigned int>(v);
	if (v < 0) {
		writeAll(fd, "-", 1);
	}
	if (u == 0) {
		writeAll(fd, "0", 1);
		return;
	}
	while (u != 0 && idx > 0) {
		buf[--idx] = static_cast<char>('0' + (u % 10U));
		u /= 10U;
	}
	writeAll(fd, buf + idx, sizeof(buf) - idx);
}

// The stack as it is, and the addresses in it that are the server's own code. backtrace() follows return addresses, so
// a damaged stack ends it, and the server with it, before it has written anything. The kernel reads the words here,
// and an address that can't be read is only an error.
static void writeStack(int fd, uintptr_t sp) {
	static uintptr_t words[CRASH_STACK_WORDS];
	size_t count = 0;
	sp &= ~uintptr_t(sizeof(uintptr_t) - 1);
	while (count < CRASH_STACK_WORDS) {
		// one at a time: a stack can end anywhere
		const uintptr_t address = sp + count * sizeof(uintptr_t);
		struct iovec to = { &words[count], sizeof(uintptr_t) };
		struct iovec from = { reinterpret_cast<void*>(address), sizeof(uintptr_t) };
		if (::process_vm_readv(::getpid(), &to, 1, &from, 1, 0) != static_cast<ssize_t>(sizeof(uintptr_t))) {
			break;
		}
		++count;
	}
	writeLiteral(fd, "XSIM_DSERVER_STACK");
	for (size_t i = 0; i < count; ++i) {
		writeLiteral(fd, " ");
		writeHex(fd, words[i]);
	}
	writeLiteral(fd, "\nXSIM_DSERVER_STACK_CODE\n");
	for (size_t i = 0; i < count; ++i) {
		if (words[i] >= reinterpret_cast<uintptr_t>(&__executable_start) && words[i] < reinterpret_cast<uintptr_t>(&etext)) {
			void* address = reinterpret_cast<void*>(words[i]);
			::backtrace_symbols_fd(&address, 1, fd);
		}
	}
}

static void crashSignalHandler(int sig, siginfo_t* info, void* uctx) {
	int fd = gCrashLogFd;
	if (fd >= 0) {
		writeLiteral(fd, "XSIM_DSERVER_FATAL sig=");
		writeDec(fd, sig);
		writeLiteral(fd, " si_addr=0x");
		writeHex(fd, reinterpret_cast<uintptr_t>(info ? info->si_addr : nullptr));
		uintptr_t sp = 0;
#ifdef __x86_64__
		uintptr_t rip = 0;
		uintptr_t rsp = 0;
		uintptr_t rbp = 0;
		uintptr_t rax = 0;
		if (uctx) {
			const auto* uc = static_cast<const ucontext_t*>(uctx);
			rip = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RIP]);
			rsp = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RSP]);
			rbp = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RBP]);
			rax = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RAX]);
		}
		sp = rsp;
		writeLiteral(fd, " rip=0x");
		writeHex(fd, rip);
		writeLiteral(fd, " rsp=0x");
		writeHex(fd, rsp);
		writeLiteral(fd, " rbp=0x");
		writeHex(fd, rbp);
		writeLiteral(fd, " rax=0x");
		writeHex(fd, rax);
		writeLiteral(fd, "\n");
#else
		if (uctx) {
			const auto* uc = static_cast<const ucontext_t*>(uctx);
			sp = static_cast<uintptr_t>(uc->uc_mcontext.sp);
			writeLiteral(fd, " pc=0x");
			writeHex(fd, static_cast<uintptr_t>(uc->uc_mcontext.pc));
			writeLiteral(fd, " sp=0x");
			writeHex(fd, sp);
			writeLiteral(fd, " lr=0x");
			writeHex(fd, static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
		}
		writeLiteral(fd, "\n");
#endif
		if (sp != 0) {
			writeStack(fd, sp);
		}
		void* frames[32];
		int n = ::backtrace(frames, 32);
		if (n > 0) {
			::backtrace_symbols_fd(frames, n, fd);
		}
	}
	sigset_t unblock;
	sigemptyset(&unblock);
	sigaddset(&unblock, sig);
	sigprocmask(SIG_UNBLOCK, &unblock, nullptr);
	::raise(sig);
}

static void terminateHandler() {
	int fd = gCrashLogFd;
	if (fd >= 0) {
		writeLiteral(fd, "XSIM_DSERVER_TERMINATE: ");
		try {
			if (auto ep = std::current_exception()) {
				std::rethrow_exception(ep);
			} else {
				writeLiteral(fd, "no active exception");
			}
		} catch (const std::exception& e) {
			writeLiteral(fd, e.what());
		} catch (...) {
			writeLiteral(fd, "non-std exception");
		}
		writeLiteral(fd, "\n");
		void* frames[32];
		int n = ::backtrace(frames, 32);
		if (n > 0) {
			::backtrace_symbols_fd(frames, n, fd);
		}
	}
	std::abort();
}

#endif // _DARLINGSERVER_CRASH_REPORT_HPP_
