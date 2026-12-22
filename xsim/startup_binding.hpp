/* A one-shot pre-guest descriptor receipt. Never supplies code-signing status.
 * The Process lifecycle lock serializes open/consume/reset. Caller authorization
 * must use SCM credentials and the actual registered Process/Thread, not headers.
 */
#ifndef XSIM_STARTUP_BINDING_HPP
#define XSIM_STARTUP_BINDING_HPP
#include "exec_witness.hpp"
#include "loader_sha256.hpp"
#include "map_identity.hpp"
#include "proc_platform.hpp"
#include "procmap_query.hpp"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <elf.h>
#include <memory>
#include <vector>

namespace Xsim {
struct OwnedDescriptor {
    int value;
    explicit OwnedDescriptor(int fd = -1): value(fd) {}
    ~OwnedDescriptor() { if (value >= 0) ::close(value); }
    OwnedDescriptor(const OwnedDescriptor&) = delete;
    OwnedDescriptor& operator=(const OwnedDescriptor&) = delete;
};
inline int readExact(int fd, void* bytes, size_t size, uint64_t offset) {
    if (offset > INT64_MAX || size > INT64_MAX - offset) return EINVAL;
    auto* cursor = static_cast<unsigned char*>(bytes);
    while (size) {
        ssize_t count = ::pread(fd, cursor, size, static_cast<off_t>(offset));
        if (count < 0) { if (errno == EINTR) continue; return errno; }
        if (!count) return EIO;
        cursor += count; offset += count; size -= count;
    }
    return 0;
}
class LoaderPin {
#if __aarch64__
    static constexpr Elf64_Half hostMachine = EM_AARCH64;
#else
    static constexpr Elf64_Half hostMachine = EM_X86_64;
#endif
    std::unique_ptr<OwnedDescriptor> file_;
    struct stat identity_{}, hashedIdentity_{};
    std::array<unsigned char, 32> hash_{};
public:
    static int digest(int fd, std::array<unsigned char, 32>& result, struct stat* hashedIdentity = nullptr) {
        struct stat before{}, after{};
        if (::fstat(fd, &before)) return errno;
        if (!S_ISREG(before.st_mode) || before.st_size < static_cast<off_t>(sizeof(Elf64_Ehdr)) ||
                before.st_size > 32 * 1024 * 1024) return ENOEXEC;
        LoaderHash::sha256 state;
        LoaderHash::sha256_init(&state);
        unsigned char bytes[8192];
        for (uint64_t at = 0; at < static_cast<uint64_t>(before.st_size);) {
            size_t size = std::min<uint64_t>(sizeof(bytes), before.st_size - at);
            int error = readExact(fd, bytes, size, at);
            if (error) return error;
            LoaderHash::sha256_update(&state, bytes, size); at += size;
        }
        if (::fstat(fd, &after)) return errno;
        if (before.st_dev != after.st_dev || before.st_ino != after.st_ino ||
                before.st_size != after.st_size || before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
                before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
                before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
                before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) return ESTALE;
        if (hashedIdentity) *hashedIdentity = after;
        LoaderHash::sha256_finish(&state, result.data());
        return 0;
    }
    int initialize(const char* path, const char* expectedHash) {
        if (file_ || !expectedHash || std::strlen(expectedHash) != 64) return EINVAL;
        auto file = std::make_unique<OwnedDescriptor>(::open(path, O_RDONLY | O_CLOEXEC));
        if (file->value < 0) return errno;
        std::array<unsigned char,32> expected{};
        for (size_t i = 0; i < 32; ++i) {
            auto nibble = [](char c) { return c >= '0' && c <= '9' ? c - '0' :
                c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
            int a = nibble(expectedHash[2*i]), b = nibble(expectedHash[2*i+1]);
            if (a < 0 || b < 0) return EINVAL;
            expected[i] = (a << 4) | b;
        }
        int error = digest(file->value, hash_, &hashedIdentity_);
        if (error) return error;
        if (hash_ != expected) return ESTALE;
        Elf64_Ehdr header{};
        if ((error = readExact(file->value, &header, sizeof(header), 0))) return error;
        if (std::memcmp(header.e_ident, ELFMAG, SELFMAG) || header.e_ident[EI_CLASS] != ELFCLASS64 ||
                header.e_ident[EI_DATA] != ELFDATA2LSB || header.e_machine != hostMachine ||
                header.e_type != ET_EXEC || header.e_phentsize != sizeof(Elf64_Phdr) ||
                !header.e_phnum || header.e_phnum > 128) return ENOEXEC;
        if (::fstat(file->value, &identity_)) return errno;
        if (header.e_phoff > static_cast<uint64_t>(identity_.st_size) ||
                header.e_phnum * sizeof(Elf64_Phdr) > identity_.st_size - header.e_phoff) return ENOEXEC;
        for (unsigned i = 0; i < header.e_phnum; ++i) {
            Elf64_Phdr segment{};
            if ((error = readExact(file->value, &segment, sizeof(segment),
                    header.e_phoff + i * sizeof(segment)))) return error;
            if (segment.p_type == PT_INTERP || segment.p_type == PT_DYNAMIC) return ENOTSUP;
        }
        file_ = std::move(file); return 0;
    }
    int matches(pid_t pid) const {
        if (!file_) return ENOTSUP;
        if (pid <= 0) return ESRCH;
        char exePath[48];
        std::snprintf(exePath, sizeof(exePath), "/proc/%d/exe", pid);
        OwnedDescriptor actual(::open(exePath, O_RDONLY | O_CLOEXEC));
        if (actual.value < 0) return errno;
        struct stat identity{};
        if (::fstat(actual.value, &identity)) return errno;
        if (identity.st_dev != identity_.st_dev || identity.st_ino != identity_.st_ino ||
                identity.st_size != identity_.st_size) return ESTALE;
        // Same inode identifies the pinned bytes. An in-place write since the
        // initialize-time hash changes ctime, which an unprivileged writer cannot
        // restore. Compare both timestamp components and size to that hash's
        // snapshot (not the later ELF-validation stat). Root resetting the clock
        // or writing the block device remains outside this guarantee. Initialize
        // always hashes; differing metadata takes the original full-hash path.
        if (identity.st_dev == hashedIdentity_.st_dev && identity.st_ino == hashedIdentity_.st_ino &&
                identity.st_size == hashedIdentity_.st_size &&
                identity.st_mtim.tv_sec == hashedIdentity_.st_mtim.tv_sec &&
                identity.st_mtim.tv_nsec == hashedIdentity_.st_mtim.tv_nsec &&
                identity.st_ctim.tv_sec == hashedIdentity_.st_ctim.tv_sec &&
                identity.st_ctim.tv_nsec == hashedIdentity_.st_ctim.tv_nsec) return 0;
        std::array<unsigned char,32> hash;
        int error = digest(actual.value, hash);
        return error ? error : hash == hash_ ? 0 : ESTALE;
    }
};

struct StartupIdentity {
    uint64_t process, epoch;
    uintptr_t task;
    uint32_t auditPid, auditVersion;
    bool operator==(const StartupIdentity& other) const {
        return process == other.process && epoch == other.epoch && task == other.task &&
            auditPid == other.auditPid && auditVersion == other.auditVersion;
    }
};
struct MainReceipt {
    uint64_t device = 0, inode = 0, fileSize = 0, offset = 0, size = 0;
    uintptr_t header = 0;
    unsigned mapDeviceMajor = 0, mapDeviceMinor = 0;
    unsigned long long mapInode = 0;
};
struct NoStartupInspection {
    void operator()(int, pid_t, uint64_t, uint64_t, uintptr_t) const {}
};
class StartupBinding {
    std::unique_ptr<ExecWitness> current_;
    std::unique_ptr<OwnedDescriptor> main_;
    StartupIdentity identity_{};
    MainReceipt receipt_{};
    pid_t pid_ = -1;
    bool open_ = false;
    uint64_t owner_ = 0, lastEpoch_ = 0;
    const char* stage_ = "empty";
public:
    const char* stage() const { return stage_; }
    void reset() { current_.reset(); main_.reset(); open_ = false; identity_ = {}; receipt_ = {}; pid_ = -1; }
    int open(pid_t pid, const StartupIdentity& identity, const LoaderPin& loader) {
        if (!identity.process || !identity.epoch || !identity.task || !identity.auditPid || !identity.auditVersion)
            return EINVAL;
        if (owner_ && owner_ != identity.process) return ESTALE;
        if (identity.epoch <= lastEpoch_) return EALREADY;
        owner_ = identity.process; lastEpoch_ = identity.epoch;
        reset();
        auto current = std::make_unique<ExecWitness>();
        int error = current->initialize(pid);
        if (!error) error = loader.matches(pid);
        uintptr_t address = 0;
        if (!error) error = current->executableAddress(address);
        uint64_t transaction = 0;
        if (!error) error = current->prepare(address, transaction);
        if (!error) error = loader.matches(pid);
        if (error) return error;
        identity_ = identity; pid_ = pid; current_ = std::move(current); open_ = true;
        return 0;
    }
    void cancelPending() { open_ = false; current_.reset(); }
    bool pending() const { return open_; }
    bool bound() const { return main_ != nullptr; }
    const MainReceipt& receipt() const { return receipt_; }
    // The caller also serializes the actual Process/task/audit/phase around
    // this snapshot. Exact trusted loader Checkin must retire old policy before
    // a raw same-loader exec can map its next guest main. Old-mm bytes alone
    // are not a general proof of target-mm equality with CLONE_VM retainers.
    int validateCurrent(const StartupIdentity& identity, const LoaderPin& loader, int cachedMapsFd = -1) const {
        if (open_ || !main_ || !current_ || !(identity == identity_)) return ESTALE;
        auto state = current_->observe(current_->active());
        if (state.state != ExecWitness::State::OldMmActive || state.error)
            return state.error ? state.error : ESTALE;
        int error = loader.matches(pid_);
        if (error) return error;
        struct stat file{};
        if (::fstat(main_->value, &file)) return errno;
        if (static_cast<uint64_t>(file.st_dev) != receipt_.device || file.st_ino != receipt_.inode)
            return ESTALE;
        bool matched = false;
        xsim_procmap_query q{};
        auto qres = (cachedMapsFd >= 0)
            ? procmapQueryFd(cachedMapsFd, static_cast<uint64_t>(receipt_.header), 0, q)
            : ProcmapQueryResult::Unsupported;
        if (qres == ProcmapQueryResult::Unsupported ||
                (cachedMapsFd >= 0 && qres == ProcmapQueryResult::NotFound)) {
            qres = procmapQueryPid(pid_, static_cast<uint64_t>(receipt_.header), 0, q);
        }
        if (qres == ProcmapQueryResult::Found) {
            matched = q.vma_end - receipt_.header >= 32 &&
                (q.vma_flags & kProcmapQueryVmaReadable) &&
                (q.vma_flags & kProcmapQueryVmaExecutable) &&
                !(q.vma_flags & kProcmapQueryVmaShared) &&
                q.inode == receipt_.mapInode &&
                q.dev_major == receipt_.mapDeviceMajor &&
                q.dev_minor == receipt_.mapDeviceMinor &&
                receipt_.offset >= receipt_.header - q.vma_start &&
                q.vma_offset == receipt_.offset - (receipt_.header - q.vma_start);
        } else if (qres == ProcmapQueryResult::Unsupported) {
            std::ifstream maps("/proc/" + std::to_string(pid_) + "/maps");
            std::string line;
            while (std::getline(maps, line)) {
                unsigned long begin, end, offset;
                unsigned deviceMajor, deviceMinor;
                unsigned long long inode;
                char permissions[5]{};
                if (std::sscanf(line.c_str(), "%lx-%lx %4s %lx %x:%x %llu", &begin, &end,
                        permissions, &offset, &deviceMajor, &deviceMinor, &inode) != 7) continue;
                if (receipt_.header < begin || receipt_.header >= end) continue;
                matched = end - receipt_.header >= 32 && permissions[0] == 'r' && permissions[2] == 'x' &&
                    permissions[3] == 'p' && inode == receipt_.mapInode &&
                    deviceMajor == receipt_.mapDeviceMajor &&
                    deviceMinor == receipt_.mapDeviceMinor && receipt_.offset >= receipt_.header - begin &&
                    offset == receipt_.offset - (receipt_.header - begin);
                break;
            }
        }
        if (!matched) return ESTALE;
        if ((error = loader.matches(pid_))) return error;
        state = current_->observe(current_->active());
        return state.state == ExecWitness::State::OldMmActive && !state.error ? 0 :
            state.error ? state.error : ESTALE;
    }
    int platform(uint32_t& value) const {
        if (!main_) return ENOTSUP;
        uint32_t header[8]{};
        if (readExact(main_->value, header, sizeof(header), receipt_.offset)) return ENOTSUP;
        if (header[5]>1024*1024 || receipt_.size<32 || header[5]>receipt_.size-32) return ENOTSUP;
        std::vector<unsigned char> bytes(32+header[5]);
        if (readExact(main_->value,bytes.data(),bytes.size(),receipt_.offset)) return ENOTSUP;
        return mainPlatform(bytes,value) ? 0 : ENOTSUP;
    }
    // All owner attempts consume the slot, including malformed/unsupported images.
    // The FD is adopted before any checks, and retained only after full matching.
    template<class Inspection = NoStartupInspection>
    int consume(int fd, const StartupIdentity& identity, const LoaderPin& loader,
            uint64_t offset, uint64_t size, uintptr_t address, Inspection inspect = {}) {
        auto file = std::make_unique<OwnedDescriptor>(fd);
        stage_ = "phase";
        if (!open_) return EALREADY;
        open_ = false;
        auto current = std::move(current_);
        int error = identity == identity_ ? 0 : ESTALE;
        stage_ = "current-mm-or-loader";
        auto observed = current->observe(current->active());
        if (!error && (observed.state != ExecWitness::State::OldMmActive || observed.error))
            error = observed.error ? observed.error : ESTALE;
        if (!error) error = loader.matches(pid_);
        if (error) { current_.reset(); return error; }
        struct stat disk{};
        stage_ = "descriptor-or-header";
        if (fd < 0) return EINVAL;
        if (::fstat(fd, &disk)) return errno;
        uint32_t header[8]{};
        if (!S_ISREG(disk.st_mode) || disk.st_size < 0 || !address || offset > INT64_MAX ||
                offset > static_cast<uint64_t>(disk.st_size) || size < sizeof(header) ||
                size > static_cast<uint64_t>(disk.st_size) - offset) return ENOEXEC;
        if ((error = readExact(fd, header, sizeof(header), offset))) return error;
        if (!isMainExecutable(header[0], header[1], header[3]) ||
                !header[4] || header[4] > 1024 || header[5] > 1024 * 1024 ||
                header[5] > size - sizeof(header)) return ENOEXEC;
        size_t covered = sizeof(header) + header[5];
        if (address > static_cast<uintptr_t>(INT64_MAX) - covered) return EINVAL;
        stage_ = "header-mapping";
        bool matched = false;
        MapFileIdentity mapId{};
        xsim_procmap_query q{};
        const auto qres = procmapQueryPid(pid_, static_cast<uint64_t>(address), 0, q);
        if (qres == ProcmapQueryResult::Found) {
            matched = covered <= q.vma_end - address &&
                (q.vma_flags & kProcmapQueryVmaReadable) &&
                (q.vma_flags & kProcmapQueryVmaExecutable) &&
                !(q.vma_flags & kProcmapQueryVmaShared) &&
                mapEntryMatchesFd(fd, disk, q.dev_major, q.dev_minor, q.inode, mapId) &&
                offset >= address - q.vma_start &&
                q.vma_offset == offset - (address - q.vma_start);
        } else if (qres == ProcmapQueryResult::Unsupported) {
            std::ifstream maps("/proc/" + std::to_string(pid_) + "/maps");
            std::string line;
            while (std::getline(maps, line)) {
                unsigned long begin, end, mapOffset;
                unsigned devMajor, devMinor;
                unsigned long long inode;
                char permissions[5]{};
                if (std::sscanf(line.c_str(), "%lx-%lx %4s %lx %x:%x %llu", &begin, &end,
                        permissions, &mapOffset, &devMajor, &devMinor, &inode) != 7) continue;
                if (address < begin || address >= end) continue;
                matched = covered <= end - address && permissions[0] == 'r' &&
                    permissions[2] == 'x' && permissions[3] == 'p' &&
                    mapEntryMatchesFd(fd, disk, devMajor, devMinor, inode, mapId) &&
                    offset >= address - begin && mapOffset == offset - (address - begin);
                break;
            }
        }
        if (!matched) return ESTALE;
        stage_ = "header-bytes";
        OwnedDescriptor memory(::open(("/proc/" + std::to_string(pid_) + "/mem").c_str(), O_RDONLY | O_CLOEXEC));
        if (memory.value < 0) return errno;
        unsigned char bytes[4096], mapped[4096];
        for (size_t at = 0; at < covered; ) {
            size_t amount = std::min(sizeof(bytes), covered - at);
            if ((error = readExact(fd, bytes, amount, offset + at)) ||
                    (error = readExact(memory.value, mapped, amount, address + at))) return error;
            if (std::memcmp(bytes, mapped, amount)) return ESTALE;
            at += amount;
        }
        inspect(fd, pid_, offset, size, address);
        stage_ = "final-mm-or-loader";
        observed = current->observe(current->active());
        if (observed.state != ExecWitness::State::OldMmActive || observed.error)
            return observed.error ? observed.error : ESTALE;
        if ((error = loader.matches(pid_))) return error;
        observed = current->observe(current->active());
        if (observed.state != ExecWitness::State::OldMmActive || observed.error)
            return observed.error ? observed.error : ESTALE;
        receipt_ = {
            disk.st_dev,
            disk.st_ino,
            static_cast<uint64_t>(disk.st_size),
            offset,
            size,
            address,
            mapId.resolved ? mapId.deviceMajor : major(disk.st_dev),
            mapId.resolved ? mapId.deviceMinor : minor(disk.st_dev),
            mapId.resolved ? mapId.inode : static_cast<unsigned long long>(disk.st_ino),
        };
        main_ = std::move(file); current_ = std::move(current); stage_ = "bound"; return 0;
    }
};
}
#endif
