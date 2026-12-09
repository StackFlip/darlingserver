/* Resolve Linux /proc/<pid>/maps (devMajor, devMinor, inode) for an open file
 * descriptor when st_dev from fstat() differs from the backing VMA s_dev (such
 * as btrfs subvolumes or overlayfs bind mounts).
 */
#ifndef XSIM_MAP_IDENTITY_HPP
#define XSIM_MAP_IDENTITY_HPP

#include <cstdint>
#include <cstdio>
#include "procmap_query.hpp"
#include <fstream>
#include <mutex>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>

namespace Xsim {

struct MapFileIdentity {
    unsigned deviceMajor = 0;
    unsigned deviceMinor = 0;
    unsigned long long inode = 0;
    bool resolved = false;
};

inline bool resolveMapIdentityForFd(int fd, const struct stat& st, MapFileIdentity& out) {
    out = {};
    if (fd < 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        return false;
    }
    long pageSize = ::sysconf(_SC_PAGESIZE);
    size_t mapLen = pageSize > 0 ? static_cast<size_t>(pageSize) : 4096u;
    void* addr = ::mmap(nullptr, mapLen, PROT_READ, MAP_PRIVATE, fd, 0);
    if (addr == MAP_FAILED) {
        return false;
    }
    uintptr_t target = reinterpret_cast<uintptr_t>(addr);
    xsim_procmap_query q{};
    const auto qres = procmapQueryPid(0, static_cast<uint64_t>(target), 0, q);
    if (qres == ProcmapQueryResult::Found) {
        if (!(q.vma_flags & kProcmapQueryVmaShared)) {
            out.deviceMajor = q.dev_major;
            out.deviceMinor = q.dev_minor;
            out.inode = static_cast<unsigned long long>(q.inode);
            out.resolved = true;
        }
        ::munmap(addr, mapLen);
        return out.resolved;
    }
    if (qres == ProcmapQueryResult::NotFound) {
        ::munmap(addr, mapLen);
        return false;
    }
    std::ifstream maps("/proc/self/maps");
    std::string line;
    while (std::getline(maps, line)) {
        unsigned long begin = 0, end = 0, mapOffset = 0;
        unsigned devMajor = 0, devMinor = 0;
        unsigned long long ino = 0;
        char perms[5] = {};
        if (std::sscanf(line.c_str(), "%lx-%lx %4s %lx %x:%x %llu",
                &begin, &end, perms, &mapOffset, &devMajor, &devMinor, &ino) != 7) {
            continue;
        }
        if (target >= begin && target < end && perms[3] == 'p') {
            out.deviceMajor = devMajor;
            out.deviceMinor = devMinor;
            out.inode = ino;
            out.resolved = true;
            break;
        }
    }
    ::munmap(addr, mapLen);
    return out.resolved;
}

inline std::mutex& subvolumeDevMapMutex() {
    static std::mutex mu;
    return mu;
}

inline std::unordered_map<dev_t, std::pair<unsigned, unsigned>>& subvolumeDevMapCache() {
    static std::unordered_map<dev_t, std::pair<unsigned, unsigned>> cache;
    return cache;
}

inline bool mapEntryMatchesFd(
        int fd,
        const struct stat& st,
        unsigned mapMajor,
        unsigned mapMinor,
        unsigned long long mapInode,
        MapFileIdentity& cache) {
    const unsigned long long statIno = static_cast<unsigned long long>(st.st_ino);
    if (mapInode == statIno &&
            mapMajor == major(st.st_dev) &&
            mapMinor == minor(st.st_dev)) {
        return true;
    }
    if (mapInode == statIno) {
        std::lock_guard<std::mutex> lock(subvolumeDevMapMutex());
        auto& devCache = subvolumeDevMapCache();
        auto it = devCache.find(st.st_dev);
        if (it != devCache.end() &&
                it->second.first == mapMajor &&
                it->second.second == mapMinor) {
            cache.deviceMajor = mapMajor;
            cache.deviceMinor = mapMinor;
            cache.inode = mapInode;
            cache.resolved = true;
            return true;
        }
    }
    if (!cache.resolved) {
        if (resolveMapIdentityForFd(fd, st, cache) && cache.inode == statIno) {
            std::lock_guard<std::mutex> lock(subvolumeDevMapMutex());
            subvolumeDevMapCache()[st.st_dev] = std::make_pair(cache.deviceMajor, cache.deviceMinor);
        }
    }
    return cache.resolved &&
        mapInode == cache.inode &&
        mapMajor == cache.deviceMajor &&
        mapMinor == cache.deviceMinor;
}

} // namespace Xsim

#endif
