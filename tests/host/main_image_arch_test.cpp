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

// The checks of a process's main executable (xsim/*.hpp, compiled unchanged) with programs of both 64-bit
// architectures. A small Mach-O file is written, mapped as the loader maps it, and inspected in this process.
#include "approved_startup_main.hpp"
#include "main_image_join.hpp"
#include "proc_platform.hpp"
#include "main_executable.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

namespace {
constexpr uint32_t kX86_64 = 0x01000007, kArm64 = 0x0100000c, kArm32 = 12, kI386 = 7, kPowerPC64 = 0x01000012;
constexpr uint32_t kMacOS = 1, kIOS = 2, kTvOS = 3, kWatchOS = 4, kIOSSimulator = 7, kTvOSSimulator = 8, kWatchOSSimulator = 9;
constexpr uint32_t kVersionMinMacOS = 0x24, kVersionMinIPhoneOS = 0x25, kVersionMinTvOS = 0x2f, kVersionMinWatchOS = 0x30;
constexpr uint64_t kBase = 0x100000000;
constexpr size_t kFileSize = 16384;
int failures = 0;

void check(bool ok, const char* what) {
	std::printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	failures += !ok;
}

void append(std::vector<unsigned char>& bytes, const void* data, size_t size) {
	auto cursor = static_cast<const unsigned char*>(data);
	bytes.insert(bytes.end(), cursor, cursor + size);
}

// an MH_EXECUTE header with one 16 KiB __TEXT segment and one platform command
std::vector<unsigned char> program(uint32_t cpu, uint32_t type, const std::vector<uint32_t>& platformCommand) {
	Xsim::JoinSegment text{};
	text.command = 0x19;
	text.commandSize = sizeof(text);
	std::memcpy(text.name, "__TEXT", 6);
	text.vmAddress = kBase;
	text.vmSize = text.fileSize = kFileSize;
	text.maximumProtection = text.initialProtection = 5;
	const uint32_t commandBytes = sizeof(text) + platformCommand.size() * 4;
	const uint32_t header[8] = { 0xfeedfacf, cpu, 0, type, 2, commandBytes, 0, 0 };
	std::vector<unsigned char> bytes;
	append(bytes, header, sizeof(header));
	append(bytes, &text, sizeof(text));
	append(bytes, platformCommand.data(), platformCommand.size() * 4);
	return bytes;
}

std::vector<uint32_t> buildVersion(uint32_t platform) { return { 0x32, 24, platform, 0x1a0000, 0x1a0000, 0 }; }
std::vector<uint32_t> versionMin(uint32_t command) { return { command, 16, 0xe0000, 0xe0000 }; }

uint32_t platformOf(uint32_t cpu, const std::vector<uint32_t>& command) {
	uint32_t platform = 0;
	return Xsim::mainPlatform(program(cpu, 2, command), platform) ? platform : 0;
}

// Without an approved record, a complete match ends in ENOTSUP; `segments` counts what matched the file.
struct Join { int error; uint32_t segments; };
Join join(uint32_t cpu, uint32_t type) {
	char path[] = "/tmp/main-image-arch.XXXXXX";
	int fd = ::mkstemp(path);
	if (fd < 0) return { errno, 0 };
	::unlink(path);
	auto bytes = program(cpu, type, buildVersion(kIOSSimulator));
	bytes.resize(kFileSize);
	int error = ::write(fd, bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()) ? 0 : EIO;
	void* mapped = error ? MAP_FAILED : ::mmap(nullptr, kFileSize, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
	if (mapped == MAP_FAILED) error = error ? error : errno;
	Join result{ error, 0 };
	if (!error) {
		auto inspected = Xsim::inspectMainImage(fd, ::getpid(), 0, kFileSize, reinterpret_cast<uintptr_t>(mapped), {});
		result = { inspected.error, inspected.segments };
		::munmap(mapped, kFileSize);
	}
	::close(fd);
	return result;
}

// Two slices of one universal program, each with its own approved record, as the header of the build gives them.
const std::string kHash(64, 'a');
const Xsim::ApprovedMainVerdict kX86Main{ kHash.c_str(), kHash.c_str(), kHash.c_str(), kHash.c_str(), kHash.c_str(), 134336, 16384, 35776 };
const Xsim::ApprovedMainVerdict kArm64Main{ kHash.c_str(), kHash.c_str(), kHash.c_str(), kHash.c_str(), kHash.c_str(), 134336, 65536, 68800 };
const Xsim::ApprovedMainVerdict kNoMain{};

const char* const kRoot = "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024";
const char* const kPolicyV1 = "71dbe4d4a1327749342c6d898c61b02e2c5419e0c6ff074d2dd8d16df4430f79";
const char* const kValidatorV1 = "75f2eb56f89cfce4291f8a2f035dd0d5b21e1e122d4444c998b59c32bbe2a2e9";
const char* const kPolicyArm64 = "e4a7954853773900c2f276e2257a760ddbe09f877a458db787620d4e6649c47d";
const char* const kValidatorArm64 = "837484c5fdc6c970a675c354a95d0d82fc0b7214351cb1414f9b9e14b45683c5";

Xsim::ApplePlatformProof proof(const char* policy, const char* validator) {
	return { Xsim::AppleSignerClass::ProductionSoftwareSigning, kRoot, policy, validator, true, true, true, true, true };
}
bool platform(const Xsim::ApplePlatformProof& evidence, bool current = true) {
	uint32_t flags = 0;
	return Xsim::productionApplePlatformStatus(evidence, current, flags) && flags == 0x24000000;
}

void approvals() {
	const Xsim::ApplePlatformProof v1 = proof(kPolicyV1, kValidatorV1), arm64 = proof(kPolicyArm64, kValidatorArm64), none{};
	const Xsim::ApprovedStartupMain list[] = { { kX86Main, v1 }, { kArm64Main, arm64 } }, empty[] = { { kNoMain, none }, { kNoMain, none } };
	auto find = [&](uint64_t file, uint64_t offset, uint64_t size) { return Xsim::approvedStartupMainFor(list, file, offset, size); };
	check(find(134336, 16384, 35776) == &list[0] && find(134336, 65536, 68800) == &list[1], "each slice has its own record");
	check(!find(134336, 16384, 68800) && !find(134336, 65536, 35776) && !find(134337, 65536, 68800) && !find(134336, 0, 134336),
		"other parts of the file have none");
	check(!Xsim::approvedStartupMainFor(empty, 0, 0, 0), "a build without records approves nothing");

	check(platform(v1) && platform(arm64), "the evidence of both validators gives the platform status");
	check(!platform(proof(kPolicyArm64, kValidatorV1)) && !platform(proof(kPolicyV1, kValidatorArm64)) && !platform(none),
		"a policy with the validator of another is refused");
	check(!platform(arm64, false), "a program that is not the current one is refused");
	bool Xsim::ApplePlatformProof::*const parts[] = { &Xsim::ApplePlatformProof::productionMarker, &Xsim::ApplePlatformProof::codeSigningEKU,
		&Xsim::ApplePlatformProof::chainConstraints, &Xsim::ApplePlatformProof::cmsAndAgility, &Xsim::ApplePlatformProof::pageAndSpecialSlots };
	bool refused = true;
	for (auto part : parts) { auto evidence = arm64; evidence.*part = false; refused = refused && !platform(evidence); }
	check(refused, "every part of the arm64 evidence is needed");
}
} // namespace

int main() {
	approvals();
	check(Xsim::isMainExecutable(0xfeedfacf, kX86_64, 2) && Xsim::isMainExecutable(0xfeedfacf, kArm64, 2),
		"x86_64 and arm64 programs are main executables");
	check(!Xsim::isMainExecutable(0xfeedfacf, kArm64, 6) && !Xsim::isMainExecutable(0xfeedfacf, kArm64, 7),
		"libraries and dynamic linkers are not");
	check(!Xsim::isMainExecutable(0xfeedface, kArm32, 2) && !Xsim::isMainExecutable(0xfeedfacf, kI386, 2) &&
		!Xsim::isMainExecutable(0xfeedfacf, kPowerPC64, 2) && !Xsim::isMainExecutable(0xcffaedfe, kArm64, 2),
		"other architectures and byte orders are not");

	auto matches = [](const Join& result) { return result.error == ENOTSUP && result.segments == 1; };
	auto refused = [](const Join& result) { return result.error == ENOEXEC && result.segments == 0; };
	check(matches(join(kX86_64, 2)), "a mapped x86_64 program matches its file");
	check(matches(join(kArm64, 2)), "a mapped arm64 program matches its file");
	check(refused(join(kPowerPC64, 2)) && refused(join(kArm64, 6)), "other images are refused");

	check(platformOf(kX86_64, buildVersion(kIOSSimulator)) == kIOSSimulator &&
		platformOf(kArm64, buildVersion(kIOSSimulator)) == kIOSSimulator, "LC_BUILD_VERSION names the platform");
	// XNU load_version(): the legacy commands mean a simulator on x86_64 and a device on arm64
	check(platformOf(kX86_64, versionMin(kVersionMinMacOS)) == kMacOS &&
		platformOf(kX86_64, versionMin(kVersionMinIPhoneOS)) == kIOSSimulator &&
		platformOf(kX86_64, versionMin(kVersionMinTvOS)) == kTvOSSimulator &&
		platformOf(kX86_64, versionMin(kVersionMinWatchOS)) == kWatchOSSimulator, "x86_64 LC_VERSION_MIN commands");
	check(platformOf(kArm64, versionMin(kVersionMinMacOS)) == kMacOS &&
		platformOf(kArm64, versionMin(kVersionMinIPhoneOS)) == kIOS &&
		platformOf(kArm64, versionMin(kVersionMinTvOS)) == kTvOS &&
		platformOf(kArm64, versionMin(kVersionMinWatchOS)) == kWatchOS, "arm64 LC_VERSION_MIN commands");
	check(platformOf(kPowerPC64, versionMin(kVersionMinMacOS)) == 0, "a legacy command of another architecture is refused");
	std::printf("%s: %d failure(s)\n", failures ? "FAIL" : "PASS", failures);
	return failures != 0;
}
