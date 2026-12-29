// Sandbox call 12, mode 0x102 (internal-include/darlingserver/sandbox-call12.hpp, compiled unchanged): the folder that
// holds an open file is accepted only when the file's handle names exactly that folder.
//   sandbox_call12_test <writable folder>
#include "darlingserver/sandbox-call12.hpp"
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

using namespace XsimSandboxCall12;

static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static Handle make(int type, const std::vector<unsigned char>& bytes) {
	Handle h;
	h.type = type;
	h.bytes = unsigned(bytes.size());
	memcpy(h.data, bytes.data(), bytes.size());
	return h;
}

static std::vector<unsigned char> join(std::vector<unsigned char> a, const std::vector<unsigned char>& b) {
	a.insert(a.end(), b.begin(), b.end());
	return a;
}

struct Layout { const char* name; long magic; int file, fileConnected, folder; std::vector<unsigned char> entryId, parentId; };

static bool matches(const Layout& l, const Handle& f, const Handle& p, const Handle& e, int fm = 7, int pm = 7, int em = 7) {
	return matchesParent(l.magic, f, fm, p, pm, e, em);
}

// ext4 and XFS: the file's handle is its own identity followed by its folder's.
static void pairs(const Layout& l) {
	std::printf("%s\n", l.name);
	const Handle entry = make(l.folder, l.entryId), parent = make(l.folder, l.parentId);
	const Handle file = make(l.fileConnected, join(l.entryId, l.parentId));
	CHECK(matches(l, file, parent, entry), "the file's own folder is accepted");
	CHECK(matches(l, make(l.file, join(l.entryId, l.parentId)), parent, entry), "also without the connectable flag");
	CHECK(!matches(l, file, parent, entry, 7, 8, 7), "a folder on another mount is refused");
	CHECK(!matches(l, file, parent, entry, 7, 7, 8), "an entry on another mount is refused");
	bool folder = false, name = false;
	for (size_t i = 0; i < l.parentId.size(); i++) { // each byte of the number and of the generation counts
		Handle other = parent; other.data[i] ^= 1; folder |= matches(l, file, other, entry);
		other = entry; other.data[i] ^= 1; name |= matches(l, file, parent, other);
	}
	CHECK(!folder, "a folder with another number or generation is refused");
	CHECK(!name, "a name that now belongs to another file is refused");
	Handle bad = file; bad.bytes -= 4;
	CHECK(!matches(l, bad, parent, entry), "a shorter file handle is refused");
	bad = parent; bad.bytes += 4;
	CHECK(!matches(l, file, bad, entry), "a longer folder handle is refused");
	bad = entry; bad.type ^= 0x80;
	CHECK(!matches(l, file, parent, bad), "an entry handle of the other width is refused");
	bad = parent; bad.type ^= 0x80;
	CHECK(!matches(l, file, bad, entry), "a folder handle of the other width is refused");
	CHECK(!matches(l, make(l.folder, l.entryId), parent, entry), "a file handle without its folder is refused");
	CHECK(!matchesParent(0x01021994 /* tmpfs */, file, 7, parent, 7, entry, 7), "another file system is refused");
}

static void live(const std::string& base) {
	const std::string a = base + "/a", b = base + "/b", path = a + "/f";
	mkdir(a.c_str(), 0755); mkdir(b.c_str(), 0755);
	Descriptor file(open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644));
	struct statfs fs{};
	if (file.get() < 0 || fstatfs(file.get(), &fs)) { CHECK(false, "a file can be made in the test folder"); return; }
	std::printf("file system %#lx\n", long(fs.f_type));
	int raw = -1, code = retainParent(file.get(), raw);
	Descriptor parent(raw);
	if (!isSupportedFilesystem(fs.f_type)) {
		CHECK(code == -45 && raw < 0, "an unsupported file system is refused");
		std::printf("SKIP the checks with real files need btrfs, ext4 or XFS\n");
		return;
	}
	CHECK(!code && raw >= 0, "the folder of a real file is found");
	struct stat want{}, got{};
	CHECK(!stat(a.c_str(), &want) && !fstat(raw, &got) && want.st_ino == got.st_ino && want.st_dev == got.st_dev, "and is the right one");
	CHECK(authorizeParent(raw, getpid(), getpid()) == 0, "it may be written");
	if (geteuid() != 0) {
		chmod(a.c_str(), 0555);
		CHECK(authorizeParent(raw, getpid(), getpid()) == -13, "not when its mode forbids it");
		chmod(a.c_str(), 0755);
	}
	const std::string moved = b + "/f";
	CHECK(!rename(path.c_str(), moved.c_str()), "the file moves to another folder");
	int second = -1; code = retainParent(file.get(), second);
	Descriptor secondParent(second);
	CHECK(!code && !stat(b.c_str(), &want) && !fstat(second, &got) && want.st_ino == got.st_ino, "its new folder is found");
	const std::string twin = a + "/g";
	CHECK(!link(moved.c_str(), twin.c_str()), "a second name is made");
	int none = -1;
	CHECK(retainParent(file.get(), none) == -45 && none < 0, "a file with two names is refused");
	unlink(moved.c_str()); unlink(twin.c_str());
	CHECK(retainParent(file.get(), none) == -45 && none < 0, "a deleted file is refused");
}

int main(int argc, char** argv) {
	if (argc != 2) return 2;
	pairs({"ext4", EXT4_MAGIC, 0x2, 0x10002, 0x1, {1,2,3,4, 5,6,7,8}, {9,10,11,12, 13,14,15,16}});
	pairs({"XFS, 32-bit numbers", XFS_MAGIC, 0x2, 0x10002, 0x1, {1,2,3,4, 5,6,7,8}, {9,10,11,12, 13,14,15,16}});
	pairs({"XFS, 64-bit numbers", XFS_MAGIC, 0x82, 0x10082, 0x81, {1,2,3,4,5,6,7,8, 9,10,11,12}, {13,14,15,16,17,18,19,20, 21,22,23,24}});
	const Layout wide{"", EXT4_MAGIC, 0x82, 0x10082, 0x81, {1,2,3,4,5,6,7,8, 9,10,11,12}, {13,14,15,16,17,18,19,20, 21,22,23,24}};
	CHECK(!matches(wide, make(0x10082, join(wide.entryId, wide.parentId)), make(0x81, wide.parentId), make(0x81, wide.entryId)),
		"ext4 has no handles with 64-bit numbers");
	live(argv[1]);
	std::printf("%d failure(s)\n", fails);
	return fails != 0;
}
