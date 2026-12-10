/* Linux exec observation only. This grants no executable or signing authority.
 * The owning Process serializes every operation under its lifecycle lock.
 * A retained /proc/PID/mem refers to the old mm: an inactive mm reads zero,
 * while an unmapped address reports EIO. A real live pidfd excludes death.
 */
#ifndef XSIM_EXEC_WITNESS_HPP
#define XSIM_EXEC_WITNESS_HPP

#include "map_identity.hpp"
#include "procmap_query.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <system_error>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace Xsim {
class ExecWitness {
    int pidfd_ = -1, memory_ = -1;
    pid_t pid_ = -1;
    uint64_t start_ = 0, serial_ = 0, active_ = 0;
    uintptr_t address_ = 0;

    static void closeFd(int& fd) { if (fd >= 0) ::close(fd); fd = -1; }
public:
    enum class State { Stale, OldMmActive, Replaced, Unavailable };
    struct Observation { State state; int error; };
    ExecWitness() = default;
    ExecWitness(const ExecWitness&) = delete;
    ExecWitness& operator=(const ExecWitness&) = delete;
    ~ExecWitness() { reset(); }

    static int starttime(pid_t pid, uint64_t& result) {
        if (pid <= 0) return ESRCH;
        char path[48];
        std::snprintf(path, sizeof(path), "/proc/%d/stat", pid);
        int fd = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return ESRCH;
        char buf[2048];
        size_t total = 0;
        while (total < sizeof(buf) - 1) {
            ssize_t n = ::read(fd, buf + total, sizeof(buf) - 1 - total);
            if (n < 0) {
                if (errno == EINTR) continue;
                ::close(fd);
                return ESRCH;
            }
            if (n == 0) break;
            total += static_cast<size_t>(n);
        }
        ::close(fd);
        if (total == 0) return ESRCH;
        buf[total] = '\0';
        const char* rparen = nullptr;
        for (size_t k = total; k > 0; --k) {
            if (buf[k - 1] == ')') {
                rparen = buf + k - 1;
                break;
            }
        }
        if (!rparen) return EIO;
        const char* p = rparen + 1;
        const char* const end = buf + total;
        const char* tokStart = nullptr;
        const char* tokEnd = nullptr;
        for (unsigned i = 0; i <= 19; ++i) {
            while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) ++p;
            if (p >= end) return EIO;
            tokStart = p;
            while (p < end && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') ++p;
            tokEnd = p;
        }
        if (!tokStart || tokStart == tokEnd || *tokStart < '0' || *tokStart > '9') return EIO;
        errno = 0;
        char* parsedEnd = nullptr;
        unsigned long long val = std::strtoull(tokStart, &parsedEnd, 10);
        if (errno != 0 || parsedEnd != tokEnd || val == 0) return EIO;
        result = static_cast<uint64_t>(val);
        return 0;
    }

    int initialize(pid_t pid) {
        if (pidfd_ >= 0 || pid <= 0) return EINVAL;
        pid_ = pid;
        pidfd_ = static_cast<int>(::syscall(SYS_pidfd_open, pid, 0));
        if (pidfd_ < 0) return errno;
        int error = starttime(pid, start_);
        if (!error) error = checkLifetime();
        if (error) reset();
        return error;
    }

    int checkLifetime() const {
        if (pidfd_ < 0) return ESRCH;
        struct pollfd entry{pidfd_, POLLIN, 0};
        int count;
        do { count = ::poll(&entry, 1, 0); } while (count < 0 && errno == EINTR);
        if (count < 0) return errno;
        if (count || entry.revents) return ESRCH;
        if (start_ != 0) return 0;
        uint64_t current = 0;
        int error = starttime(pid_, current);
        if (error) return error;
        return current == start_ ? 0 : ESRCH;
    }

    int executableAddress(uintptr_t& address) const {
        int error = checkLifetime();
        if (error) return error;
        int exeFd = ::open(("/proc/" + std::to_string(pid_) + "/exe").c_str(), O_RDONLY | O_CLOEXEC);
        if (exeFd < 0) return errno;
        struct ExeGuard {
            int fd;
            ~ExeGuard() { if (fd >= 0) ::close(fd); }
        } exeGuard{exeFd};
        struct stat executable{};
        if (::fstat(exeFd, &executable)) return errno;
        MapFileIdentity mapId{};
        int mapsFd = openProcMapsFd(pid_);
        bool useIoctl = (mapsFd >= 0 && procmapQuerySupported().load(std::memory_order_relaxed));
        if (useIoctl) {
            uint64_t cursor = 0;
            const uint64_t flags = kProcmapQueryCoveringOrNextVma |
                kProcmapQueryVmaReadable |
                kProcmapQueryVmaExecutable |
                kProcmapQueryFileBackedVma;
            for (;;) {
                xsim_procmap_query q{};
                const auto qres = procmapQueryFd(mapsFd, cursor, flags, q);
                if (qres == ProcmapQueryResult::NotFound) {
                    ::close(mapsFd);
                    return ENOTSUP;
                }
                if (qres == ProcmapQueryResult::Unsupported) {
                    useIoctl = false;
                    break;
                }
                if (q.vma_start < q.vma_end &&
                        (q.vma_flags & kProcmapQueryVmaReadable) &&
                        (q.vma_flags & kProcmapQueryVmaExecutable) &&
                        mapEntryMatchesFd(exeFd, executable, q.dev_major, q.dev_minor, q.inode, mapId)) {
                    ::close(mapsFd);
                    address = static_cast<uintptr_t>(q.vma_start);
                    return checkLifetime();
                }
                if (q.vma_end <= cursor) {
                    ::close(mapsFd);
                    return ENOTSUP;
                }
                cursor = q.vma_end;
            }
        }
        if (mapsFd >= 0) {
            ::close(mapsFd);
        }
        std::ifstream maps("/proc/" + std::to_string(pid_) + "/maps");
        std::string line;
        while (std::getline(maps, line)) {
            unsigned long begin, end, offset;
            unsigned deviceMajor, deviceMinor;
            unsigned long long inode;
            char permissions[5] = {};
            if (std::sscanf(line.c_str(), "%lx-%lx %4s %lx %x:%x %llu", &begin, &end,
                    permissions, &offset, &deviceMajor, &deviceMinor, &inode) != 7) continue;
            if (begin < end && permissions[0] == 'r' && permissions[2] == 'x' &&
                    mapEntryMatchesFd(exeFd, executable, deviceMajor, deviceMinor, inode, mapId)) {
                address = begin;
                return checkLifetime();
            }
        }
        return ENOTSUP;
    }

    int prepare(uintptr_t address, uint64_t& transaction) {
        if (active_) return EBUSY;
        int error = checkLifetime();
        if (error) return error;
        if (!address || address > static_cast<uintptr_t>(std::numeric_limits<off_t>::max())) return EINVAL;
        int memory = ::open(("/proc/" + std::to_string(pid_) + "/mem").c_str(), O_RDONLY | O_CLOEXEC);
        if (memory < 0) return errno;
        unsigned char byte;
        ssize_t count;
        do { count = ::pread(memory, &byte, 1, static_cast<off_t>(address)); } while (count < 0 && errno == EINTR);
        error = count == 1 ? checkLifetime() : count < 0 ? errno : EAGAIN;
        if (!error && serial_ == UINT64_MAX) error = EOVERFLOW;
        if (error) { ::close(memory); return error; }
        memory_ = memory; address_ = address; active_ = ++serial_; transaction = active_;
        return 0;
    }

    Observation observe(uint64_t transaction) const {
        if (!transaction || transaction != active_) return {State::Stale, ESTALE};
        int error = checkLifetime();
        if (error) return {State::Unavailable, error};
        unsigned char byte;
        ssize_t count;
        do { count = ::pread(memory_, &byte, 1, static_cast<off_t>(address_)); } while (count < 0 && errno == EINTR);
        int readError = count < 0 ? errno : 0;
        error = checkLifetime();
        if (error) return {State::Unavailable, error};
        if (count == 0) return {State::Replaced, 0};
        if (count == 1 || readError == EIO) return {State::OldMmActive, readError};
        return {State::Unavailable, readError ? readError : EIO};
    }

    bool finish(uint64_t transaction) {
        if (!transaction || transaction != active_) return false;
        closeFd(memory_); active_ = 0; address_ = 0; return true;
    }
    uint64_t active() const { return active_; }
    void reset() { closeFd(memory_); closeFd(pidfd_); active_ = 0; address_ = 0; }
};
}
#endif
