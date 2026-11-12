#pragma once
/* Whole-owner registry. Linux errors are returned to the RPC boundary, which
 * translates them to Darwin. The FUSE device/anchor contract and descriptor-based statmount superblock
 * keys cover the explicitly listed represented types. Other types refuse.
 * XNU reference: vfs_subr.c:1980-2010, vfs_vnops.c:1568-1573. */
#include <cerrno>
#include <cstdint>
#include <limits>
#include <mutex>
#include <new>
#include <vector>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <sys/syscall.h>

namespace Xsim {
class FilesystemIdentity {
    struct Descriptor {
        int fd;
        explicit Descriptor(int value):fd(value) {}
        ~Descriptor() { if (fd >= 0) close(fd); }
        Descriptor(const Descriptor&) = delete;
        Descriptor& operator=(const Descriptor&) = delete;
    };
    struct Entry { uint64_t device; long type; uint32_t low; int anchor; };
    // Linux 7.2 statmount(457), STATMOUNT_BY_FD, STATMOUNT_SB_BASIC.
    // Read the superblock device directly. Inode st_dev can differ on overlay
    // non-directories and btrfs subvolumes. A retained fd pins that superblock.
    struct MountRequest { uint32_t size, fd; uint64_t id, mask, ns; };
    struct MountResult { uint32_t size, options; uint64_t mask;
        uint32_t major, minor; uint64_t magic; unsigned char rest[480]; };
    static int key(int fd, const struct stat& st, const struct statfs& fs, uint64_t& device) {
        if (fs.f_type == 0x65735546) { device=st.st_dev; return 0; }
        switch (fs.f_type) {
            case 0x794c7630: case 0x9123683e: case 0x01021994:
            case 0x9fa0: case 0x62656572: case 0x63677270:
            case 0x1cd1: case 0x19800202: case 0xef53: case 0x58465342: break;
            default: return EOPNOTSUPP;
        }
        MountRequest request{32,uint32_t(fd),0,1,0}; MountResult result{};
        static_assert(sizeof(MountResult)==512);
        if (syscall(457,&request,&result,sizeof(result),1)) return errno;
        if (!(result.mask&1) || result.magic!=uint64_t(fs.f_type)) return EOPNOTSUPP;
        device=(uint64_t(result.major)<<32)|result.minor;
        return 0;
    }
    std::mutex lock;
    std::vector<Entry> entries;
    uint64_t epoch_ = 0, next_ = 1;
    size_t ceiling_;
    uint32_t last_;
    bool closed_ = false;
public:
    explicit FilesystemIdentity(size_t ceiling=4096, uint32_t last=UINT32_MAX):
        ceiling_(ceiling), last_(last) {
        if (getrandom(&epoch_, sizeof(epoch_), 0) != sizeof(epoch_) || !epoch_)
            epoch_ = 0; // fail closed, no clock/PID/process-local allocator
    }
    FilesystemIdentity(const FilesystemIdentity&) = delete;
    ~FilesystemIdentity() { shutdown(); }
    void shutdown() {
        std::lock_guard guard(lock);
        closed_ = true;
        for (auto& entry: entries) { close(entry.anchor); entry.anchor = -1; }
        // IDs remain tombstoned. Shutdown is irreversible.
    }
    uint64_t epoch() const { return epoch_; }
    /* Consumes fd on every path, including malformed admission and epoch.
     * caller admission is performed from SCM_CREDENTIALS before this method.
     * expected=0 is only the client's first identity request, before any ID
     * can have entered its caches. Surviving clients must retain the epoch. */
    int lookup(int fd, bool admitted, uint64_t expected,
               uint64_t& epoch, uint32_t& low, uint32_t& high) {
        Descriptor received(fd);
        epoch=0; low=0; high=0;
        std::lock_guard guard(lock);
        if (!admitted) return EPERM;
        if (closed_ || !epoch_) return EIO;
        if (expected && expected != epoch_) return ESTALE;
        struct stat st{}; struct statfs fs{};
        if (fstat(fd, &st) || fstatfs(fd, &fs)) return errno;
        uint64_t device=0; int error=key(fd,st,fs,device); if (error) return error;
        for (const auto& entry: entries) {
            if (entry.device == device && entry.type == fs.f_type) {
                // A dead FUSE daemon fails fstatfs above before publishing ID.
                epoch=epoch_; low=entry.low; high=uint32_t(epoch_ >> 32);
                return 0;
            }
        }
        if (entries.size() >= ceiling_) return ENFILE;
        if (next_ > last_) return EOVERFLOW;
        uint32_t candidate = uint32_t(next_);
        // Check the consumed low-word namespace, not only the full pair.
        for (;;) {
            bool collision = !candidate;
            for (const auto& entry: entries) collision |= entry.low == candidate;
            if (!collision) break;
            if (++next_ > last_) return EOVERFLOW;
            candidate = uint32_t(next_);
        }
        try { entries.push_back({device, fs.f_type, candidate, fd}); }
        catch (const std::bad_alloc&) { return ENOMEM; }
        received.fd = -1;
        ++next_; // uint64_t prevents 32-bit wrap, including UINT32_MAX
        epoch=epoch_; low=candidate; high=uint32_t(epoch_ >> 32);
        return 0;
    }
    size_t size() { std::lock_guard guard(lock); return entries.size(); }
};
}
