// Where a fatal signal report finds the program counter and the frames in each saved thread state (xsim/fatal_frame.hpp).
#include "fatal_frame.hpp"

#include <cstdio>

#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; } } while (0)

int main() {
	uint64_t words[Xsim::FatalFrame::kWords];
	for (unsigned i = 0; i < Xsim::FatalFrame::kWords; ++i) {
		words[i] = 0x1000 + i;
	}
	// x86_thread_state64_t: rax rbx rcx rdx rdi rsi rbp rsp r8-r15 rip
	auto x86 = Xsim::FatalFrame::fromThreadState(words, false);
	CHECK(x86.pc == 0x1010 && x86.sp == 0x1007 && x86.fp == 0x1006 && x86.lr == 0);
	CHECK(Xsim::FatalFrame::bytes(false) == 21 * 8);
	// arm_thread_state64_t: x0-x28 fp lr sp pc cpsr; cpsr shares its word with padding
	auto arm = Xsim::FatalFrame::fromThreadState(words, true);
	CHECK(arm.pc == 0x1020 && arm.sp == 0x101f && arm.fp == 0x101d && arm.lr == 0x101e);
	CHECK(Xsim::FatalFrame::bytes(true) == 34 * 8);
	CHECK(Xsim::FatalFrame::bytes(true) <= sizeof(words));

	CHECK(x86.registers(words) == " rip=0x1010 rsp=0x1007 rbp=0x1006 rax=0x1000 rcx=0x1002 rdx=0x1003 rdi=0x1004 rsi=0x1005");
	CHECK(arm.registers(words) == " pc=0x1020 sp=0x101f fp=0x101d lr=0x101e x0=0x1000 x1=0x1001 x2=0x1002 x3=0x1003 x8=0x1008");
	puts("fatal_frame: ok");
	return 0;
}
