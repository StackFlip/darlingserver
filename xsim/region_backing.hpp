/* Resolve the Linux backing file descriptor for a guest shared memory region,
 * preserving Docker CAP_SYS_ADMIN map_files fast path and supporting rootless
 * user-namespace containers where /proc/<pid>/map_files open() fails with EPERM.
 */
#ifndef XSIM_REGION_BACKING_HPP
#define XSIM_REGION_BACKING_HPP

#include "map_identity.hpp"
#include "procmap_query.hpp"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <unordered_set>
#include <vector>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif

namespace Xsim {

struct RegionVmaIdentity {
    unsigned devMajor = 0;
    unsigned devMinor = 0;
    unsigned long long inode = 0;
    bool valid = false;
};

inline bool parseFastHex(const char*& p, const char* end, uint64_t& out) {
    if (p >= end) {
        return false;
    }
    uint64_t val = 0;
    size_t digits = 0;
    while (p < end) {
        unsigned char c = static_cast<unsigned char>(*p);
        unsigned digit;
        if (c >= '0' && c <= '9') {
            digit = static_cast<unsigned>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = static_cast<unsigned>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            digit = static_cast<unsigned>(c - 'A' + 10);
        } else {
            break;
        }
        val = (val << 4) | digit;
        ++p;
        ++digits;
    }
    if (digits == 0) {
        return false;
    }
    out = val;
    return true;
}

inline bool parseFastDec(const char*& p, const char* end, uint64_t& out) {
    if (p >= end) {
        return false;
    }
    uint64_t val = 0;
    size_t digits = 0;
    while (p < end) {
        unsigned char c = static_cast<unsigned char>(*p);
        if (c < '0' || c > '9') {
            break;
        }
        val = val * 10ULL + static_cast<uint64_t>(c - '0');
        ++p;
        ++digits;
    }
    if (digits == 0) {
        return false;
    }
    out = val;
    return true;
}

inline void skipMapsSpaces(const char*& p, const char* end) {
    while (p < end && (*p == ' ' || *p == '\t')) {
        ++p;
    }
}

inline bool lookupProcessVmaIdentity(int pid, uintptr_t start, uintptr_t end, RegionVmaIdentity& out, int knownMapsFd = -1) {
    out = {};
    if (pid <= 0 || start >= end) {
        return false;
    }
    xsim_procmap_query q{};
    const auto qres = (knownMapsFd >= 0)
        ? procmapQueryFd(knownMapsFd, static_cast<uint64_t>(start), 0, q)
        : procmapQueryPid(pid, static_cast<uint64_t>(start), 0, q);
    if (qres == ProcmapQueryResult::Found) {
        if (q.vma_start <= static_cast<uint64_t>(start) &&
                static_cast<uint64_t>(end) <= q.vma_end) {
            out = RegionVmaIdentity{
                q.dev_major,
                q.dev_minor,
                static_cast<unsigned long long>(q.inode),
                true,
            };
            return true;
        }
        return false;
    }
    if (qres == ProcmapQueryResult::NotFound) {
        return false;
    }
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    std::vector<char> buf(65536);
    size_t used = 0;
    RegionVmaIdentity containing{};
    bool stopEarly = false;
    for (;;) {
        if (used == buf.size()) {
            if (buf.size() >= 1024u * 1024u) {
                break;
            }
            buf.resize(buf.size() * 2);
        }
        ssize_t n = ::read(fd, buf.data() + used, buf.size() - used);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        const size_t avail = used + static_cast<size_t>(n);
        const char* cur = buf.data();
        const char* limit = buf.data() + avail;
        while (cur < limit) {
            const void* nlPtr = std::memchr(cur, '\n', static_cast<size_t>(limit - cur));
            if (!nlPtr && n > 0) {
                break;
            }
            const char* lineEnd = nlPtr ? static_cast<const char*>(nlPtr) : limit;
            const char* p = cur;
            uint64_t beginVal = 0, endVal = 0;
            if (parseFastHex(p, lineEnd, beginVal) && p < lineEnd && *p == '-') {
                ++p;
                if (parseFastHex(p, lineEnd, endVal)) {
                    if (beginVal > static_cast<uint64_t>(start)) {
                        stopEarly = true;
                        break;
                    }
                    if (beginVal <= static_cast<uint64_t>(start) && static_cast<uint64_t>(end) <= endVal) {
                        skipMapsSpaces(p, lineEnd);
                        while (p < lineEnd && *p != ' ' && *p != '\t') {
                            ++p;
                        }
                        skipMapsSpaces(p, lineEnd);
                        uint64_t offsetVal = 0, majVal = 0, minVal = 0, inoVal = 0;
                        if (parseFastHex(p, lineEnd, offsetVal)) {
                            skipMapsSpaces(p, lineEnd);
                            if (parseFastHex(p, lineEnd, majVal) && p < lineEnd && *p == ':') {
                                ++p;
                                if (parseFastHex(p, lineEnd, minVal)) {
                                    skipMapsSpaces(p, lineEnd);
                                    if (parseFastDec(p, lineEnd, inoVal)) {
                                        RegionVmaIdentity match{
                                            static_cast<unsigned>(majVal),
                                            static_cast<unsigned>(minVal),
                                            static_cast<unsigned long long>(inoVal),
                                            true,
                                        };
                                        if (beginVal == static_cast<uint64_t>(start) &&
                                                endVal == static_cast<uint64_t>(end)) {
                                            ::close(fd);
                                            out = match;
                                            return true;
                                        }
                                        if (!containing.valid) {
                                            containing = match;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            cur = nlPtr ? (lineEnd + 1) : limit;
        }
        if (stopEarly || n == 0) {
            break;
        }
        used = static_cast<size_t>(limit - cur);
        if (used > 0 && cur != buf.data()) {
            std::memmove(buf.data(), cur, used);
        }
    }
    ::close(fd);
    if (containing.valid) {
        out = containing;
        return true;
    }
    return false;
}

inline bool processHasVmaInode(int pid, unsigned devMajor, unsigned devMinor, unsigned long long inode, int knownMapsFd = -1) {
    if (pid <= 0 || inode == 0) {
        return false;
    }
    const bool ownMapsFd = (knownMapsFd < 0);
    int mapsFd = ownMapsFd ? openProcMapsFd(pid) : knownMapsFd;
    if (mapsFd < 0) {
        return false;
    }
    auto closeOwnMapsFd = [&]() {
        if (ownMapsFd && mapsFd >= 0) {
            ::close(mapsFd);
            mapsFd = -1;
        }
    };
    if (procmapQuerySupported().load(std::memory_order_relaxed)) {
        uint64_t cursor = 0;
        const uint64_t flags = kProcmapQueryCoveringOrNextVma |
            kProcmapQueryVmaShared |
            kProcmapQueryFileBackedVma;
        for (;;) {
            xsim_procmap_query q{};
            const auto qres = procmapQueryFd(mapsFd, cursor, flags, q);
            if (qres == ProcmapQueryResult::NotFound) {
                closeOwnMapsFd();
                return false;
            }
            if (qres == ProcmapQueryResult::Unsupported) {
                break;
            }
            if ((q.vma_flags & kProcmapQueryVmaShared) &&
                    q.dev_major == devMajor &&
                    q.dev_minor == devMinor &&
                    q.inode == inode) {
                closeOwnMapsFd();
                return true;
            }
            if (q.vma_end <= cursor) {
                closeOwnMapsFd();
                return false;
            }
            cursor = q.vma_end;
        }
    }
    closeOwnMapsFd();
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    if (!maps.is_open()) {
        return false;
    }
    std::string line;
    while (std::getline(maps, line)) {
        unsigned long begin = 0, lineEnd = 0, mapOffset = 0;
        unsigned maj = 0, min = 0;
        unsigned long long ino = 0;
        char perms[5] = {};
        if (std::sscanf(line.c_str(), "%lx-%lx %4s %lx %x:%x %llu",
                &begin, &lineEnd, perms, &mapOffset, &maj, &min, &ino) != 7) {
            continue;
        }
        if (perms[3] == 's' && maj == devMajor && min == devMinor && ino == inode) {
            return true;
        }
    }
    return false;
}

struct SharedVmaKey {
    unsigned maj = 0;
    unsigned min = 0;
    unsigned long long ino = 0;

    bool operator==(const SharedVmaKey& other) const {
        return maj == other.maj && min == other.min && ino == other.ino;
    }
};

struct SharedVmaKeyHash {
    size_t operator()(const SharedVmaKey& k) const noexcept {
        uint64_t h = static_cast<uint64_t>(k.ino);
        h ^= (static_cast<uint64_t>(k.maj) << 32) ^ static_cast<uint64_t>(k.min);
        h *= 0x9e3779b97f4a7c15ULL;
        return static_cast<size_t>(h ^ (h >> 32));
    }
};

inline void filterMappedSharedVmaInodes(
        int pid,
        const RegionVmaIdentity* keys,
        bool* stillMapped,
        size_t count,
        int knownMapsFd = -1) {
    if (!keys || !stillMapped || count == 0) {
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        stillMapped[i] = false;
    }
    if (pid <= 0) {
        return;
    }
    const bool ownMapsFd = (knownMapsFd < 0);
    int mapsFd = ownMapsFd ? openProcMapsFd(pid) : knownMapsFd;
    if (mapsFd < 0) {
        for (size_t i = 0; i < count; ++i) {
            stillMapped[i] = true;
        }
        return;
    }
    std::unordered_set<SharedVmaKey, SharedVmaKeyHash> mapped;
    mapped.reserve(count * 2);
    bool ioctlDone = false;
    if (procmapQuerySupported().load(std::memory_order_relaxed)) {
        uint64_t cursor = 0;
        const uint64_t flags = kProcmapQueryCoveringOrNextVma |
            kProcmapQueryVmaShared |
            kProcmapQueryFileBackedVma;
        ioctlDone = true;
        for (;;) {
            xsim_procmap_query q{};
            const auto qres = procmapQueryFd(mapsFd, cursor, flags, q);
            if (qres == ProcmapQueryResult::NotFound) {
                break;
            }
            if (qres == ProcmapQueryResult::Unsupported) {
                ioctlDone = false;
                mapped.clear();
                break;
            }
            if ((q.vma_flags & kProcmapQueryVmaShared) && q.inode != 0) {
                mapped.insert(SharedVmaKey{
                    q.dev_major,
                    q.dev_minor,
                    static_cast<unsigned long long>(q.inode),
                });
            }
            if (q.vma_end <= cursor) {
                break;
            }
            cursor = q.vma_end;
        }
    }
    if (ownMapsFd) {
        ::close(mapsFd);
    }
    if (!ioctlDone) {
        std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
        if (!maps.is_open()) {
            for (size_t i = 0; i < count; ++i) {
                stillMapped[i] = true;
            }
            return;
        }
        std::string line;
        while (std::getline(maps, line)) {
            unsigned long begin = 0, lineEnd = 0, mapOffset = 0;
            unsigned maj = 0, min = 0;
            unsigned long long ino = 0;
            char perms[5] = {};
            if (std::sscanf(line.c_str(), "%lx-%lx %4s %lx %x:%x %llu",
                    &begin, &lineEnd, perms, &mapOffset, &maj, &min, &ino) != 7) {
                continue;
            }
            if (perms[3] == 's' && ino != 0) {
                mapped.insert(SharedVmaKey{maj, min, ino});
            }
        }
    }
    for (size_t i = 0; i < count; ++i) {
        if (keys[i].inode != 0 &&
                mapped.find(SharedVmaKey{keys[i].devMajor, keys[i].devMinor, keys[i].inode}) != mapped.end()) {
            stillMapped[i] = true;
        }
    }
}

inline int reopenDescriptorReadonly(int fd) {
    if (fd < 0) {
        return -1;
    }
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    return ::open(path, O_RDONLY | O_CLOEXEC);
}

inline bool isProcMapFilesBlocked() {
    static std::once_flag once;
    static bool blocked = false;
    std::call_once(once, []() {
        std::ifstream maps("/proc/self/maps");
        std::string line;
        while (std::getline(maps, line)) {
            unsigned long begin = 0, end = 0;
            if (std::sscanf(line.c_str(), "%lx-%lx", &begin, &end) != 2 || begin >= end) {
                continue;
            }
            char path[128];
            std::snprintf(path, sizeof(path), "/proc/self/map_files/%lx-%lx", begin, end);
            int fd = ::open(path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                ::close(fd);
                blocked = false;
                return;
            }
            if (errno == EPERM || errno == EACCES) {
                blocked = true;
                return;
            }
        }
    });
    return blocked;
}

inline std::string truncateDiagTail(const std::string& s, size_t maxLen = 80) {
    if (s.size() <= maxLen) {
        return s;
    }
    return "..." + s.substr(s.size() - (maxLen - 3));
}

inline int openRegionBackingFd(
        int pid,
        uintptr_t start,
        uintptr_t end,
        bool writable,
        bool* outMapFilesBlocked,
        RegionVmaIdentity* outVma,
        int* outCacheFd,
        bool* outCacheWritable,
        const RegionVmaIdentity* knownVma = nullptr,
        std::string* outDiag = nullptr,
        int knownMapsFd = -1,
        int knownPidFd = -1) {
    if (outMapFilesBlocked) {
        *outMapFilesBlocked = false;
    }
    if (outVma) {
        *outVma = (knownVma && knownVma->valid) ? *knownVma : RegionVmaIdentity{};
    }
    if (outCacheFd) {
        *outCacheFd = -1;
    }
    if (outCacheWritable) {
        *outCacheWritable = false;
    }
    if (outDiag) {
        outDiag->clear();
    }
    if (pid <= 0 || start >= end) {
        if (outDiag) {
            *outDiag = "stage=args";
        }
        return -1;
    }

    char mapFilesPath[128];
    std::snprintf(
        mapFilesPath,
        sizeof(mapFilesPath),
        "/proc/%d/map_files/%lx-%lx",
        pid,
        static_cast<unsigned long>(start),
        static_cast<unsigned long>(end));

    const int openFlags = (writable ? O_RDWR : O_RDONLY) | O_CLOEXEC;
    if (!isProcMapFilesBlocked()) {
        int directFd = ::open(mapFilesPath, openFlags);
        if (directFd >= 0) {
            return directFd;
        }
        const int directErr = errno;
        if (directErr != EPERM && directErr != EACCES) {
            if (outDiag) {
                *outDiag = "stage=direct err=" + std::to_string(directErr);
            }
            return -1;
        }
    }
    if (outMapFilesBlocked) {
        *outMapFilesBlocked = true;
    }

    RegionVmaIdentity vma{};
    if (knownVma && knownVma->valid && knownVma->inode != 0) {
        vma = *knownVma;
    } else if (!lookupProcessVmaIdentity(pid, start, end, vma, knownMapsFd)) {
        if (outDiag) {
            *outDiag = "stage=lookup_vma";
        }
        return -1;
    }
    if (outVma) {
        *outVma = vma;
    }

    char linkBuf[PATH_MAX];
    ssize_t linkLen = ::readlink(mapFilesPath, linkBuf, sizeof(linkBuf) - 1);
    if (linkLen <= 0) {
        const int rlErr = errno;
        if (outDiag) {
            *outDiag = "stage=readlink err=" + std::to_string(rlErr);
        }
        return -1;
    }
    linkBuf[linkLen] = '\0';
    const std::string linkTarget(linkBuf, static_cast<size_t>(linkLen));

    static constexpr const char kDeletedSuffix[] = " (deleted)";
    static constexpr size_t kDeletedLen = sizeof(kDeletedSuffix) - 1;
    const bool isDeleted = linkTarget.size() >= kDeletedLen &&
        linkTarget.compare(linkTarget.size() - kDeletedLen, kDeletedLen, kDeletedSuffix) == 0;

    int pathErr = 0;
    int pathMatchFail = 0;
    if (!isDeleted && linkTarget[0] == '/') {
        auto tryOpenPath = [&](int flags, int& errOut) -> int {
            int fd = ::open(linkTarget.c_str(), flags);
            if (fd < 0 && errno == ENOENT) {
                const std::string procRootPath = "/proc/" + std::to_string(pid) + "/root" + linkTarget;
                fd = ::open(procRootPath.c_str(), flags);
            }
            errOut = (fd < 0) ? errno : 0;
            return fd;
        };
        int fileFd = -1;
        bool openedWritable = writable;
        if (!writable && outCacheFd) {
            int rwErr = 0;
            fileFd = tryOpenPath(O_RDWR | O_CLOEXEC, rwErr);
            if (fileFd >= 0) {
                openedWritable = true;
            } else if (rwErr == EACCES || rwErr == EROFS || rwErr == ETXTBSY) {
                fileFd = tryOpenPath(openFlags, pathErr);
            } else {
                pathErr = rwErr;
            }
        } else {
            fileFd = tryOpenPath(openFlags, pathErr);
        }
        if (fileFd >= 0) {
            struct stat st{};
            MapFileIdentity cache{};
            if (::fstat(fileFd, &st) == 0 &&
                    mapEntryMatchesFd(fileFd, st, vma.devMajor, vma.devMinor, vma.inode, cache)) {
                if (!writable && openedWritable) {
                    int roFd = reopenDescriptorReadonly(fileFd);
                    if (roFd >= 0) {
                        *outCacheFd = fileFd;
                        if (outCacheWritable) {
                            *outCacheWritable = true;
                        }
                        return roFd;
                    }
                    ::close(fileFd);
                    fileFd = tryOpenPath(openFlags, pathErr);
                    openedWritable = false;
                    if (fileFd >= 0) {
                        struct stat roSt{};
                        MapFileIdentity roCache{};
                        if (::fstat(fileFd, &roSt) != 0 ||
                                !mapEntryMatchesFd(fileFd, roSt, vma.devMajor, vma.devMinor, vma.inode, roCache)) {
                            pathMatchFail = 1;
                            ::close(fileFd);
                            fileFd = -1;
                        }
                    }
                }
                if (fileFd >= 0) {
                    if (outCacheFd) {
                        int dupFd = ::fcntl(fileFd, F_DUPFD_CLOEXEC, 0);
                        if (dupFd >= 0) {
                            *outCacheFd = dupFd;
                            if (outCacheWritable) {
                                *outCacheWritable = writable;
                            }
                        }
                    }
                    return fileFd;
                }
            } else {
                pathMatchFail = 1;
                ::close(fileFd);
            }
        }
    }

    const bool ownPfd = (knownPidFd < 0);
    int pfd = ownPfd ? static_cast<int>(::syscall(SYS_pidfd_open, pid, 0U)) : knownPidFd;
    if (pfd < 0) {
        const int pfdErr = errno;
        if (outDiag) {
            *outDiag = "stage=pidfd_open link=" + truncateDiagTail(linkTarget) +
                " del=" + std::to_string(isDeleted ? 1 : 0) +
                " path_err=" + std::to_string(pathErr) +
                " path_mf=" + std::to_string(pathMatchFail) +
                " pidfd_err=" + std::to_string(pfdErr);
        }
        return -1;
    }
    const std::string fdDirPath = "/proc/" + std::to_string(pid) + "/fd";
    DIR* dir = ::opendir(fdDirPath.c_str());
    int dfd = dir ? ::dirfd(dir) : -1;
    if (!dir || dfd < 0) {
        const int dirErr = errno;
        if (dir) {
            ::closedir(dir);
        }
        if (ownPfd) {
            ::close(pfd);
        }
        if (outDiag) {
            *outDiag = "stage=opendir link=" + truncateDiagTail(linkTarget) +
                " del=" + std::to_string(isDeleted ? 1 : 0) +
                " path_err=" + std::to_string(pathErr) +
                " dir_err=" + std::to_string(dirErr);
        }
        return -1;
    }

    int stackFds[1024];
    size_t stackCount = 0;
    std::vector<int> overflowFds;
    struct dirent* ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') {
            continue;
        }
        errno = 0;
        char* endPtr = nullptr;
        unsigned long parsed = std::strtoul(ent->d_name, &endPtr, 10);
        if (errno != 0 || endPtr == ent->d_name || *endPtr != '\0' || parsed > static_cast<unsigned long>(INT_MAX)) {
            continue;
        }
        const int guestFd = static_cast<int>(parsed);
        if (overflowFds.empty() && stackCount < (sizeof(stackFds) / sizeof(stackFds[0]))) {
            stackFds[stackCount++] = guestFd;
        } else {
            if (overflowFds.empty()) {
                overflowFds.assign(stackFds, stackFds + stackCount);
            }
            overflowFds.push_back(guestFd);
        }
    }
    int* fdPtr = overflowFds.empty() ? stackFds : overflowFds.data();
    const size_t fdTotal = overflowFds.empty() ? stackCount : overflowFds.size();
    std::sort(fdPtr, fdPtr + fdTotal, std::less<int>());

    int resultFd = -1;
    int fdsMatched = 0;
    int getfdErr = 0;
    int fdMatchFail = 0;
    int fdAccRej = 0;
    int reopenErr = 0;
    for (size_t idx = 0; idx < fdTotal; ++idx) {
        const int guestFd = fdPtr[idx];
        char fdName[16];
        std::snprintf(fdName, sizeof(fdName), "%d", guestFd);

        if (vma.inode != 0) {
            struct stat fdSt{};
            if (::fstatat(dfd, fdName, &fdSt, 0) != 0 ||
                    static_cast<unsigned long long>(fdSt.st_ino) != vma.inode) {
                continue;
            }
        } else {
            char fdBuf[PATH_MAX];
            ssize_t fdLen = ::readlinkat(dfd, fdName, fdBuf, sizeof(fdBuf) - 1);
            if (fdLen != linkLen || std::memcmp(fdBuf, linkBuf, static_cast<size_t>(linkLen)) != 0) {
                continue;
            }
        }
        fdsMatched++;

        int got = static_cast<int>(::syscall(SYS_pidfd_getfd, pfd, guestFd, 0U));
        if (got < 0) {
            getfdErr = errno;
            continue;
        }
        ::fcntl(got, F_SETFD, FD_CLOEXEC);

        struct stat st{};
        MapFileIdentity cache{};
        if (::fstat(got, &st) != 0 ||
                !mapEntryMatchesFd(got, st, vma.devMajor, vma.devMinor, vma.inode, cache)) {
            fdMatchFail++;
            ::close(got);
            continue;
        }

        int fl = ::fcntl(got, F_GETFL);
        if (fl < 0) {
            fdAccRej++;
            ::close(got);
            continue;
        }
        int acc = fl & O_ACCMODE;
        if (acc == O_WRONLY) {
            fdAccRej++;
            ::close(got);
            continue;
        }
        bool gotWritable = (acc == O_RDWR);
        if (writable && !gotWritable) {
            fdAccRej++;
            ::close(got);
            continue;
        }

        int cachedFd = -1;
        if (outCacheFd) {
            cachedFd = ::fcntl(got, F_DUPFD_CLOEXEC, 0);
        }
        if (!writable && gotWritable) {
            int ro = reopenDescriptorReadonly(got);
            int roErrno = errno;
            ::close(got);
            if (ro < 0) {
                reopenErr = roErrno;
                if (cachedFd >= 0) {
                    ::close(cachedFd);
                }
                continue;
            }
            got = ro;
        }
        if (outCacheFd && cachedFd >= 0) {
            *outCacheFd = cachedFd;
            if (outCacheWritable) {
                *outCacheWritable = gotWritable;
            }
        }
        resultFd = got;
        break;
    }

    ::closedir(dir);
    if (ownPfd) {
        ::close(pfd);
    }
    if (resultFd < 0 && outDiag) {
        *outDiag = "stage=path_and_fd link=" + truncateDiagTail(linkTarget) +
            " del=" + std::to_string(isDeleted ? 1 : 0) +
            " path_err=" + std::to_string(pathErr) +
            " path_mf=" + std::to_string(pathMatchFail) +
            " fds=" + std::to_string(fdsMatched) +
            " getfd_err=" + std::to_string(getfdErr) +
            " fd_mf=" + std::to_string(fdMatchFail) +
            " acc_rej=" + std::to_string(fdAccRej) +
            " reopen_err=" + std::to_string(reopenErr);
    }
    return resultFd;
}

} // namespace Xsim

#endif
