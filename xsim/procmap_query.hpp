/* Fast Linux kernel VMA lookup via ioctl(PROCMAP_QUERY) on /proc/<pid>/maps.
 * Preserves identical /proc/<pid>/maps semantics with runtime ENOTTY fallback
 * when running on kernels older than Linux 6.11.
 */
#ifndef XSIM_PROCMAP_QUERY_HPP
#define XSIM_PROCMAP_QUERY_HPP

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace Xsim {

struct xsim_procmap_query {
    uint64_t size;
    uint64_t query_flags;
    uint64_t query_addr;
    uint64_t vma_start;
    uint64_t vma_end;
    uint64_t vma_flags;
    uint64_t vma_page_size;
    uint64_t vma_offset;
    uint64_t inode;
    uint32_t dev_major;
    uint32_t dev_minor;
    uint32_t vma_name_size;
    uint32_t build_id_size;
    uint64_t vma_name_addr;
    uint64_t build_id_addr;
};
static_assert(sizeof(xsim_procmap_query) == 104, "Linux procmap_query ABI");

inline constexpr uint64_t kProcmapQueryVmaReadable = 0x01ULL;
inline constexpr uint64_t kProcmapQueryVmaWritable = 0x02ULL;
inline constexpr uint64_t kProcmapQueryVmaExecutable = 0x04ULL;
inline constexpr uint64_t kProcmapQueryVmaShared = 0x08ULL;
inline constexpr uint64_t kProcmapQueryCoveringOrNextVma = 0x10ULL;
inline constexpr uint64_t kProcmapQueryFileBackedVma = 0x20ULL;

inline constexpr unsigned long kProcmapQueryIoctl =
    static_cast<unsigned long>(_IOWR('f', 17, xsim_procmap_query));

enum class ProcmapQueryResult {
    Found,
    NotFound,
    Unsupported,
};

inline std::atomic<bool>& procmapQuerySupported() {
    static std::atomic<bool> supported{true};
    return supported;
}

inline int openProcMapsFd(int pid) {
    char path[64];
    if (pid <= 0) {
        std::snprintf(path, sizeof(path), "/proc/self/maps");
    } else {
        std::snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    }
    return ::open(path, O_RDONLY | O_CLOEXEC);
}

inline ProcmapQueryResult procmapQueryFd(
        int fd,
        uint64_t addr,
        uint64_t queryFlags,
        xsim_procmap_query& out) {
    if (fd < 0) {
        return ProcmapQueryResult::NotFound;
    }
    if (!procmapQuerySupported().load(std::memory_order_relaxed)) {
        return ProcmapQueryResult::Unsupported;
    }
    for (;;) {
        out = {};
        out.size = sizeof(out);
        out.query_flags = queryFlags;
        out.query_addr = addr;
        if (::ioctl(fd, kProcmapQueryIoctl, &out) == 0) {
            return ProcmapQueryResult::Found;
        }
        const int err = errno;
        if (err == EINTR) {
            continue;
        }
        if (err == ENOENT || err == ESRCH) {
            return ProcmapQueryResult::NotFound;
        }
        if (err == ENOTTY || err == EOPNOTSUPP || err == ENOSYS) {
            procmapQuerySupported().store(false, std::memory_order_relaxed);
            return ProcmapQueryResult::Unsupported;
        }
        return ProcmapQueryResult::Unsupported;
    }
}

inline ProcmapQueryResult procmapQueryPid(
        int pid,
        uint64_t addr,
        uint64_t queryFlags,
        xsim_procmap_query& out) {
    if (!procmapQuerySupported().load(std::memory_order_relaxed)) {
        return ProcmapQueryResult::Unsupported;
    }
    int fd = openProcMapsFd(pid);
    if (fd < 0) {
        return ProcmapQueryResult::NotFound;
    }
    ProcmapQueryResult res = procmapQueryFd(fd, addr, queryFlags, out);
    ::close(fd);
    return res;
}

} // namespace Xsim

#endif
