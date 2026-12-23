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

// The signature validation of fcntl(F_ADDFILESIGS_RETURN) (xsim/codesign.c, compiled unchanged) with the hash page
// sizes that XNU's cs_validate_codedirectory() accepts: from 4 KiB up to the kernel's page size, which is 4 KiB on
// x86_64 and 16 KiB on arm64 (bsd/kern/ubc_subr.c, PAGE_SHIFT_4K and PAGE_SHIFT).
#include "codesign.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

enum { DIRECTORY_SIZE = 160, HASH_OFFSET = 120, HASH_SIZE = 32, EBADEXEC_DARWIN = 85, CODE_LIMIT = 0x5001 };

static int fails;
#define CHECK(c, what) do { int ok_ = (c); printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static void put_be32(uint8_t* p, uint32_t value) {
	p[0] = value >> 24; p[1] = value >> 16; p[2] = value >> 8; p[3] = value;
}

static long read_memory(void* context, void* buffer, int length, int64_t offset) {
	if (offset < 0 || length < 0 || offset + length > DIRECTORY_SIZE)
		return -22;
	memcpy(buffer, (const uint8_t*)context + offset, (size_t)length);
	return length;
}

// a CodeDirectory (version 0x20001) with one SHA-256 code hash and hash pages of 1 << shift bytes
static void make_directory(uint8_t directory[DIRECTORY_SIZE], uint8_t shift) {
	memset(directory, 0, DIRECTORY_SIZE);
	put_be32(directory, 0xfade0c02u);
	put_be32(directory + 4, DIRECTORY_SIZE);
	put_be32(directory + 8, 0x20001u);
	put_be32(directory + 16, HASH_OFFSET);
	put_be32(directory + 20, 112); // identifier: an empty string
	put_be32(directory + 28, 1);
	put_be32(directory + 32, CODE_LIMIT);
	directory[36] = HASH_SIZE;
	directory[37] = 2; // CS_HASHTYPE_SHA256
	directory[39] = shift;
}

static long registered_end(uint8_t shift, unsigned page_shift, int64_t* end) {
	uint8_t directory[DIRECTORY_SIZE];
	make_directory(directory, shift);
	struct xsim_file_signature signature = { 0, 0, DIRECTORY_SIZE };
	long result = xsim_register_file_signature(read_memory, directory, &signature, page_shift);
	*end = signature.file_start;
	return result;
}

static bool accepted(uint8_t shift, unsigned page_shift, int64_t expected_end) {
	int64_t end = -1;
	long result = registered_end(shift, page_shift, &end);
	return result == 0 && end == expected_end;
}

static bool refused(uint8_t shift, unsigned page_shift) {
	int64_t end = -1;
	// a refused signature leaves the caller's file_start alone
	return registered_end(shift, page_shift, &end) == -EBADEXEC_DARWIN && end == 0;
}

int main(void) {
	CHECK(accepted(12, XSIM_PAGE_SHIFT_X86_64, 0x6000), "x86_64: 4 KiB hash pages, end rounded up to 4 KiB");
	CHECK(refused(13, XSIM_PAGE_SHIFT_X86_64) && refused(14, XSIM_PAGE_SHIFT_X86_64), "x86_64: larger hash pages are refused");
	CHECK(accepted(12, XSIM_PAGE_SHIFT_ARM64, 0x6000), "arm64: 4 KiB hash pages");
	CHECK(accepted(13, XSIM_PAGE_SHIFT_ARM64, 0x6000), "arm64: 8 KiB hash pages");
	CHECK(accepted(14, XSIM_PAGE_SHIFT_ARM64, 0x8000), "arm64: 16 KiB hash pages, end rounded up to 16 KiB");
	CHECK(refused(15, XSIM_PAGE_SHIFT_ARM64) && refused(255, XSIM_PAGE_SHIFT_ARM64), "arm64: hash pages over 16 KiB are refused");
	CHECK(refused(0, XSIM_PAGE_SHIFT_ARM64) && refused(11, XSIM_PAGE_SHIFT_ARM64) && refused(0, XSIM_PAGE_SHIFT_X86_64),
		"both: hash pages under 4 KiB, and a hash without pages, are refused");
	printf("%s: %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
	return fails ? 1 : 0;
}
