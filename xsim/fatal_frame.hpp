#pragma once

#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>

namespace Xsim {

/** The program counter and frame registers in the 64-bit thread state that mldr saves for a fatal signal. */
struct FatalFrame {
	static constexpr size_t kWords = 34;

	bool arm64;
	uint64_t pc, sp, fp;
	uint64_t lr; // 0 on x86_64, which keeps the return address on the stack

	/** The part of the saved state to read: x86_thread_state64_t or arm_thread_state64_t. */
	static constexpr size_t bytes(bool arm64) {
		return (arm64 ? 34 : 21) * sizeof(uint64_t);
	}

	static FatalFrame fromThreadState(const uint64_t (&words)[kWords], bool arm64) {
		if (arm64) {
			return {true, words[32], words[31], words[29], words[30]};
		}
		return {false, words[16], words[7], words[6], 0};
	}

	std::string registers(const uint64_t (&words)[kWords]) const {
		std::ostringstream out;
		out << std::hex;
		if (arm64) {
			out << " pc=0x" << pc << " sp=0x" << sp << " fp=0x" << fp << " lr=0x" << lr
			    << " x0=0x" << words[0] << " x1=0x" << words[1] << " x2=0x" << words[2]
			    << " x3=0x" << words[3] << " x8=0x" << words[8];
		} else {
			out << " rip=0x" << pc << " rsp=0x" << sp << " rbp=0x" << fp
			    << " rax=0x" << words[0] << " rcx=0x" << words[2] << " rdx=0x" << words[3]
			    << " rdi=0x" << words[4] << " rsi=0x" << words[5];
		}
		return out.str();
	}
};

}
