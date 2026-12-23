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


// The value of the apple string "executable_boothash", which XNU (bsd/kern/kern_exec.c, exec_add_apple_strings())
// passes to every signed main executable.
#ifndef XSIM_EXECUTABLE_BOOTHASH_HPP
#define XSIM_EXECUTABLE_BOOTHASH_HPP

extern "C" {
#include "codesign.h"
}
#include "loader_sha256.hpp"

#include <sys/random.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <system_error>

namespace Xsim {

using BootHash = std::array<uint8_t, 20>;

// What XNU draws once per boot. The salt never leaves the server.
struct BootSecret {
	uint32_t salt;
	char session[37]; // a UUID string with its NUL
};

inline void fillRandom(void* buffer, size_t size) {
	// a request of at most 256 bytes is not cut short once the kernel's pool is initialised (getrandom(2))
	ssize_t got;
	do got = ::getrandom(buffer, size, 0); while (got < 0 && errno == EINTR);
	if (got != ssize_t(size)) throw std::system_error(errno, std::generic_category(), "getrandom");
}

inline BootSecret newBootSecret() {
	BootSecret secret{};
	uint8_t u[16];
	fillRandom(&secret.salt, sizeof(secret.salt));
	fillRandom(u, sizeof(u));
	u[6] = (u[6] & 0x0f) | 0x40; // RFC 4122: version 4,
	u[8] = (u[8] & 0x3f) | 0x80; // variant 1
	std::snprintf(secret.session, sizeof(secret.session),
		"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
	return secret;
}

// False, with `hash` unchanged, when the executable has no signature that XNU would register: XNU passes no string then.
inline bool executableBootHash(xsim_read_at readAt, void* context, const xsim_file_signature& signature,
                               unsigned pageShift, const BootSecret& boot, BootHash& hash) {
	xsim_signature_info info{};
	if (signature.blob_size == 0 || xsim_validate_file_signature(readAt, context, &signature, pageShift, &info) != 0)
		return false;
	LoaderHash::sha256 state;
	uint8_t digest[32];
	LoaderHash::sha256_init(&state);
	LoaderHash::sha256_update(&state, reinterpret_cast<const uint8_t*>(&boot.salt), sizeof(boot.salt));
	LoaderHash::sha256_update(&state, reinterpret_cast<const uint8_t*>(boot.session), sizeof(boot.session));
	LoaderHash::sha256_update(&state, info.cdhash, sizeof(info.cdhash));
	LoaderHash::sha256_finish(&state, digest);
	std::copy_n(digest, hash.size(), hash.begin());
	return true;
}

} // namespace Xsim

#endif
