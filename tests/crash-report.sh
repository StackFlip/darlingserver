#!/usr/bin/env bash
# Check that a crash of the server leaves its reason in the log, also when the stack is damaged (src/crash-report.hpp).
# Usage: tests/crash-report.sh
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat >"$work/test.cpp" <<'C'
#include "crash-report.hpp"
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/resource.h>

// a stack like a microthread's, with nothing mapped after it
static char* makeStack() {
	const size_t size = 64 * 1024;
	char* memory = static_cast<char*>(mmap(nullptr, size + 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
	munmap(memory + size, 4096);
	return memory + size;
}

extern "C" __attribute__((noinline)) void markedCaller() { asm volatile("nop"); }

__attribute__((noinline)) static void writeNull() {
	int* volatile nowhere = nullptr;
	*static_cast<volatile int*>(nowhere) = 1;
}

// returns to `target`, on a stack whose only sensible word is markedCaller
static void crashAt(uintptr_t target, uintptr_t sp) {
#ifdef __x86_64__
	asm volatile("movq %1, %%rsp\n\txorl %%ebp, %%ebp\n\tjmp *%0" :: "r"(target), "r"(sp));
#else
	asm volatile("mov sp, %1\n\tmov x29, #0\n\tbr %0" :: "r"(target), "r"(sp));
#endif
	__builtin_unreachable();
}

int main(int argc, char** argv) {
	struct rlimit none = { 0, 0 };
	setrlimit(RLIMIT_CORE, &none);
	gCrashLogFd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0600);
	static char alternate[64 * 1024];
	stack_t stack{};
	stack.ss_sp = alternate;
	stack.ss_size = sizeof(alternate);
	sigaltstack(&stack, nullptr);
	struct sigaction action{};
	action.sa_sigaction = crashSignalHandler;
	action.sa_flags = SA_SIGINFO | SA_RESETHAND | SA_ONSTACK;
	sigaction(SIGSEGV, &action, nullptr);
	sigaction(SIGABRT, &action, nullptr);
	std::set_terminate(terminateHandler);

	char* top = makeStack();
	uintptr_t* words = reinterpret_cast<uintptr_t*>(top) - 8;
	words[3] = reinterpret_cast<uintptr_t>(&markedCaller) + 1;
	if (!strcmp(argv[1], "plain")) writeNull();
	if (!strcmp(argv[1], "wild")) crashAt(0x76d0a4bca0e8, reinterpret_cast<uintptr_t>(words));
	if (!strcmp(argv[1], "nostack")) crashAt(0x76d0a4bca0e8, 0x76d0a4bcb000);
	if (!strcmp(argv[1], "throw")) throw 1;
	(void)argc;
	return 9;
}
C
${CXX:-c++} -std=c++17 -O1 -g -Wall -Wextra -Werror -rdynamic -I"$root/src" "$work/test.cpp" -o "$work/test"

failed=0
check() {
    local how=$1 signal=$2 status=0
    shift 2
    { "$work/test" "$how" "$work/log"; } 2>/dev/null || status=$?
    [[ $status == $((128 + signal)) ]] || { echo "FAIL: $how ended with $status, not signal $signal"; failed=1; }
    local expected
    for expected in "$@"; do
        grep -Eq -- "$expected" "$work/log" || { echo "FAIL: $how left no '$expected'"; sed 's/^/    /' "$work/log" | cut -c1-200; failed=1; }
    done
}
check plain 11 '^XSIM_DSERVER_FATAL sig=11 si_addr=0x0' '^XSIM_DSERVER_STACK [0-9a-f]' '\(main\+0x'
check wild 11 '^XSIM_DSERVER_FATAL sig=11 si_addr=0x76d0a4bca0e8' '^XSIM_DSERVER_STACK( [0-9a-f]+){8}$' '\(markedCaller\+0x1\)'
check nostack 11 '^XSIM_DSERVER_FATAL sig=11 si_addr=0x76d0a4bca0e8' '^XSIM_DSERVER_STACK$'
check throw 6 '^XSIM_DSERVER_TERMINATE: non-std exception' '^XSIM_DSERVER_FATAL sig=6'
[[ $failed == 0 ]] && echo "crash-report: all cases passed"
exit "$failed"
