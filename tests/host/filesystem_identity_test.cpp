// The volume identities of the guest (internal-include/filesystem-identity.hpp, compiled unchanged): a device number
// names one volume, as on macOS, although Linux can mount several directories of one file system.
#include "filesystem-identity.hpp"
#include <cstdio>
#include <cstdlib>
#include <sched.h>
#include <string>
#include <sys/mount.h>

static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

struct Probe: Xsim::FilesystemIdentity {
	static int keyOf(const std::string& path, uint64_t& device, std::string& root, bool byDescriptor) {
		int fd = open(path.c_str(), O_PATH | O_CLOEXEC);
		struct stat st{}; struct statfs fs{};
		if (fd < 0 || fstat(fd, &st) || fstatfs(fd, &fs)) return errno;
		int error = key(fd, st, fs, device, root, byDescriptor);
		close(fd);
		return error;
	}
};

static std::string base;

static uint32_t number(Xsim::FilesystemIdentity& registry, const char* path) {
	uint64_t epoch = 0; uint32_t low = 0, high = 0;
	int error = registry.lookup(open((base + path).c_str(), O_PATH | O_CLOEXEC), true, 0, epoch, low, high);
	if (error) std::printf("lookup of %s: error %d\n", path, error);
	return error ? 0 : low;
}

static bool put(const char* path, const std::string& text) {
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	bool written = fd >= 0 && write(fd, text.data(), text.size()) == ssize_t(text.size());
	if (fd >= 0) close(fd);
	return written;
}

static bool enterNamespace() {
	std::string uid = "0 " + std::to_string(getuid()) + " 1", gid = "0 " + std::to_string(getgid()) + " 1";
	return unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0 && put("/proc/self/setgroups", "deny") &&
		put("/proc/self/uid_map", uid) && put("/proc/self/gid_map", gid) &&
		mount("tmpfs", base.c_str(), "tmpfs", 0, nullptr) == 0;
}

static bool bind(const char* from, const char* to) {
	mkdir((base + to).c_str(), 0700);
	return mount((base + from).c_str(), (base + to).c_str(), nullptr, MS_BIND, nullptr) == 0;
}

int main(int argc, char** argv) {
	if (argc != 2) return 2;
	base = argv[1];
	if (!enterNamespace()) {
		std::printf("SKIP mounts are not permitted here (error %d)\n", errno);
		return 0;
	}
	for (auto name: {"/a", "/a/inside", "/b"}) mkdir((base + name).c_str(), 0700);
	CHECK(bind("/a", "/on-a") && bind("/b", "/on-b") && bind("/a", "/on-a-again"), "the test's mounts");

	uint64_t noDevice; std::string noRoot;
	if (Probe::keyOf(base, noDevice, noRoot, true) == ENOSYS) {
		std::printf("SKIP statmount is not available here (an old kernel, or a container that forbids it)\n");
		return 0;
	}

	Xsim::FilesystemIdentity registry;
	uint32_t whole = number(registry, ""), a = number(registry, "/on-a"), b = number(registry, "/on-b");
	CHECK(whole && a && b, "every mount has a number");
	CHECK(whole != a && whole != b && a != b, "directories of one file system that are mounted apart are volumes of their own");
	CHECK(number(registry, "/on-a/inside") == a, "a file has the number of its mount");
	CHECK(number(registry, "/a/inside") == whole, "the same file reached through the other mount has that one's number");
	CHECK(number(registry, "/on-a-again") == a, "two mounts of one directory are one volume");
	CHECK(number(registry, "/on-b") == b && number(registry, "") == whole, "numbers don't change");
	CHECK(registry.size() == 3, "one entry for each volume");

	// kernels before STATMOUNT_BY_FD give the same answer by mount ID
	for (auto name: {"", "/on-a", "/on-b/"}) {
		uint64_t device = 0, deviceByID = 1; std::string root, rootByID = "-";
		int error = Probe::keyOf(base + name, device, root, true), errorByID = Probe::keyOf(base + name, deviceByID, rootByID, false);
		CHECK(!error && !errorByID && device == deviceByID && root == rootByID, "the lookup by mount ID agrees");
	}

	uint64_t epoch; uint32_t low, high;
	CHECK(registry.lookup(open(base.c_str(), O_PATH), false, 0, epoch, low, high) == EPERM && !low, "a caller that is not admitted");
	CHECK(registry.lookup(open(base.c_str(), O_PATH), true, registry.epoch() + 1, epoch, low, high) == ESTALE && !low, "an identity of another server");
	CHECK(registry.lookup(-1, true, 0, epoch, low, high) == EBADF && !low, "no descriptor");
	registry.shutdown();
	CHECK(registry.lookup(open(base.c_str(), O_PATH), true, 0, epoch, low, high) == EIO && !low, "after shutdown");
	std::printf(fails ? "%d FAILED\n" : "ALL PASSED\n", fails);
	return fails != 0;
}
