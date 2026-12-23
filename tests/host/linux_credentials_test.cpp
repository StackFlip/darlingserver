// The identity of a task that enters from Linux, read from the text of /proc/<pid>/status.
#include <darlingserver/linux_credentials.hpp>
#include <cassert>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <unistd.h>

static const std::string ids = "Name:\tapp\nUid:\t1000\t1001\t1002\t1003\nGid:\t20\t21\t22\t23\n";

static xsim_credentials parse(const std::string& text) {
	xsim_credentials result{};
	assert(Xsim::parseLinuxCredentials(text, result));
	return result;
}

int main() {
	// The effective GID comes first, also without a group line or with an empty one.
	for (const auto* groups : {"", "Groups:\t\n", "Groups:\t21 \n"}) {
		const auto got = parse(ids + groups);
		assert(got.uid[0] == 1000 && got.uid[1] == 1001 && got.uid[2] == 1002);
		assert(got.gid[0] == 20 && got.gid[1] == 21 && got.gid[2] == 22);
		assert(got.ngroups == 1 && got.groups[0] == 21);
		assert(got.gmuid == XSIM_KAUTH_UID_NONE && got.flags == 0 && got.changed == 0);
	}

	const auto several = parse(ids + "Groups:\t4 21 27 4 \nNStgid:\t7\n");
	assert(several.ngroups == 3 && several.groups[0] == 21 && several.groups[1] == 4 && several.groups[2] == 27);

	// Sixteen groups fit. One more makes the list unknown instead of wrong.
	std::string many = ids + "Groups:\t";
	for (int i = 0; i < 15; ++i)
		many += std::to_string(100 + i) + " ";
	assert(parse(many + "\n").ngroups == XSIM_NGROUPS);
	const auto overflow = parse(many + "999 \n");
	assert(overflow.ngroups == 0 && overflow.groups[0] == 0 && overflow.uid[1] == 1001);

	xsim_credentials untouched{};
	untouched.uid[0] = 42;
	for (const auto& bad : {std::string(), std::string("Uid:\t1\t1\t1\t1\n"), std::string("Uid:\t1\t1\nGid:\t1\t1\t1\t1\n"),
	                        ids + "Groups:\t4 x\n", ids + "Groups:\t4294967296\n"}) {
		assert(!Xsim::parseLinuxCredentials(bad, untouched));
		assert(untouched.uid[0] == 42);
	}

	std::ifstream file("/proc/self/status");
	const auto own = parse({std::istreambuf_iterator<char>(file), {}});
	assert(own.uid[1] == geteuid() && own.gid[1] == getegid());
	assert(own.ngroups == 0 || own.groups[0] == getegid());
	std::puts("linux credentials: ok");
	return 0;
}
