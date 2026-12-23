/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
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

// The value of the apple string "executable_boothash" (xsim/executable_boothash.hpp). XNU (bsd/kern/kern_exec.c,
// exec_add_apple_strings()) hashes a per-boot salt, the boot session UUID string with its NUL and the CDHash of the
// main executable with SHA-256 and passes the first 20 bytes; an unsigned executable gets no string.
#include "executable_boothash.hpp"

#include <cstdio>
#include <cstring>

namespace {

constexpr size_t DIRECTORY_SIZE = 160;
int fails = 0;

void check(bool ok, const char* what) {
	std::printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok) fails++;
}

void putBe32(uint8_t* p, uint32_t value) {
	p[0] = value >> 24; p[1] = value >> 16; p[2] = value >> 8; p[3] = value;
}

long readMemory(void* context, void* buffer, int length, int64_t offset) {
	if (offset < 0 || length < 0 || offset + length > int64_t(DIRECTORY_SIZE)) return -22;
	std::memcpy(buffer, static_cast<const uint8_t*>(context) + offset, size_t(length));
	return length;
}

// a CodeDirectory (version 0x20001) with one SHA-256 code hash of `code` and 16 KiB hash pages
void makeDirectory(uint8_t (&directory)[DIRECTORY_SIZE], uint8_t code) {
	std::memset(directory, 0, DIRECTORY_SIZE);
	putBe32(directory, 0xfade0c02u);
	putBe32(directory + 4, DIRECTORY_SIZE);
	putBe32(directory + 8, 0x20001u);
	putBe32(directory + 16, 120);
	putBe32(directory + 20, 112);
	putBe32(directory + 28, 1);
	putBe32(directory + 32, 0x1000);
	directory[36] = 32;
	directory[37] = 2;
	directory[39] = 14;
	directory[120] = code;
}

} // namespace

int main() {
	const Xsim::BootSecret boot{0x04030201u, "00112233-4455-6677-8899-AABBCCDDEEFF"};
	const Xsim::BootSecret otherSalt{0x04030202u, "00112233-4455-6677-8899-AABBCCDDEEFF"};
	const Xsim::BootSecret otherSession{0x04030201u, "00112233-4455-6677-8899-AABBCCDDEEFE"};
	uint8_t first[DIRECTORY_SIZE], second[DIRECTORY_SIZE], bad[DIRECTORY_SIZE];
	makeDirectory(first, 1);
	makeDirectory(second, 2);
	makeDirectory(bad, 1);
	bad[0] = 0;
	const xsim_file_signature signature{0, 0, DIRECTORY_SIZE};
	Xsim::BootHash a{}, b{};

	// computed independently: sha256(salt + uuid + NUL + sha256(directory)[:20])[:20]
	const Xsim::BootHash expected{{
		0xa4, 0xf2, 0xfa, 0xed, 0xca, 0x7c, 0xf7, 0x7d, 0xd1, 0x53,
		0x4b, 0x99, 0xb7, 0x8e, 0x6c, 0x63, 0x0c, 0x16, 0x1f, 0x7d,
	}};
	check(Xsim::executableBootHash(readMemory, first, signature, 14, boot, a) && a == expected, "the hash XNU computes");
	check(Xsim::executableBootHash(readMemory, first, signature, 14, boot, b) && a == b, "stable for one executable and boot");
	check(Xsim::executableBootHash(readMemory, second, signature, 14, boot, b) && a != b, "differs for another executable");
	check(Xsim::executableBootHash(readMemory, first, signature, 14, otherSalt, b) && a != b, "differs with another salt");
	check(Xsim::executableBootHash(readMemory, first, signature, 14, otherSession, b) && a != b, "differs in another session");

	const Xsim::BootHash untouched = b;
	check(!Xsim::executableBootHash(readMemory, bad, signature, 14, boot, b) && b == untouched, "none for a damaged signature");
	const xsim_file_signature empty{0, 0, 0};
	check(!Xsim::executableBootHash(readMemory, first, empty, 14, boot, b) && b == untouched, "none without a signature");
	const xsim_file_signature outside{0, DIRECTORY_SIZE, DIRECTORY_SIZE};
	check(!Xsim::executableBootHash(readMemory, first, outside, 14, boot, b) && b == untouched, "none for an unreadable one");

	const Xsim::BootSecret own = Xsim::newBootSecret();
	check(std::strlen(own.session) == 36 && own.session[8] == '-' && own.session[14] == '4', "the session is a random UUID");
	check(std::strcmp(own.session, Xsim::newBootSecret().session) != 0, "each server start has its own");
	return fails ? 1 : 0;
}
