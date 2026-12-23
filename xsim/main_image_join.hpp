/* Evidence-only join of actual file-backed segments to an approved offline
 * verifier record. This has no platform policy or current-status authority.
 * The owner keeps its authenticated startup/task lock and current-mm witness
 * across this inspection. Read-only mount observation is not backing proof.
 */
#ifndef XSIM_MAIN_IMAGE_JOIN_HPP
#define XSIM_MAIN_IMAGE_JOIN_HPP
#include "loader_sha256.hpp"
#include "main_executable.hpp"
#include "map_identity.hpp"
#include "procmap_query.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <openssl/evp.h>
#include <string>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <unistd.h>
namespace Xsim {
struct ApprovedMainVerdict {
    const char *imageHash = "", *sliceHash = "", *verdictHash = "", *policyHash = "", *validatorHash = "";
    uint64_t fileSize = 0, offset = 0, size = 0;
};
struct MainImageJoin {
    int error = ENOTSUP;
    uint32_t segments = 0;
    uint64_t fileBytes = 0;
    bool mountReadonly = false, backingProven = false, verdictMatched = false;
};
inline int joinRead(int fd, void* data, size_t size, uint64_t offset) {
    if (offset > INT64_MAX || size > INT64_MAX - offset) return EINVAL;
    auto cursor = static_cast<unsigned char*>(data);
    while (size) {
        ssize_t count = ::pread(fd, cursor, size, offset);
        if (count < 0) { if (errno == EINTR) continue; return errno; }
        if (!count) return EIO;
        cursor += count; offset += count; size -= count;
    }
    return 0;
}
struct EvpMdCtx {
    EVP_MD_CTX* ptr = nullptr;
    EvpMdCtx() : ptr(EVP_MD_CTX_new()) {}
    ~EvpMdCtx() { if (ptr) EVP_MD_CTX_free(ptr); }
    EvpMdCtx(const EvpMdCtx&) = delete;
    EvpMdCtx& operator=(const EvpMdCtx&) = delete;
};
inline void formatSha256Hex(const unsigned char digest[32], std::string& result) {
    static const char hex[] = "0123456789abcdef";
    result.clear();
    result.reserve(64);
    for (size_t i = 0; i < 32; ++i) {
        result += hex[digest[i] >> 4];
        result += hex[digest[i] & 15];
    }
}
inline int joinHash(int fd, uint64_t offset, uint64_t size, std::string& result) {
    if (offset > INT64_MAX || size > 512 * 1024 * 1024 || size > INT64_MAX - offset) return EINVAL;
    EvpMdCtx ctx;
    if (!ctx.ptr || EVP_DigestInit_ex(ctx.ptr, EVP_sha256(), nullptr) != 1) return EIO;
    std::vector<unsigned char> bytes(262144);
    unsigned char digest[32];
    unsigned int digestLen = 0;
    for (uint64_t at = 0; at < size; ) {
        size_t amount = std::min<uint64_t>(bytes.size(), size - at);
        int error = joinRead(fd, bytes.data(), amount, offset + at);
        if (error) return error;
        if (EVP_DigestUpdate(ctx.ptr, bytes.data(), amount) != 1) return EIO;
        at += amount;
    }
    if (EVP_DigestFinal_ex(ctx.ptr, digest, &digestLen) != 1 || digestLen != 32) return EIO;
    formatSha256Hex(digest, result);
    return 0;
}
inline int joinHashImageAndSlice(int fd, uint64_t fileSize, uint64_t sliceOffset, uint64_t sliceSize,
        std::string& imageHashOut, std::string& sliceHashOut) {
    if (fileSize > 512 * 1024 * 1024 || sliceOffset > fileSize || sliceSize > fileSize - sliceOffset) return EINVAL;
    if (sliceOffset == 0 && sliceSize == fileSize) {
        int error = joinHash(fd, 0, fileSize, imageHashOut);
        if (error == 0) sliceHashOut = imageHashOut;
        return error;
    }
    EvpMdCtx imgCtx, sliceCtx;
    if (!imgCtx.ptr || !sliceCtx.ptr ||
            EVP_DigestInit_ex(imgCtx.ptr, EVP_sha256(), nullptr) != 1 ||
            EVP_DigestInit_ex(sliceCtx.ptr, EVP_sha256(), nullptr) != 1) {
        return EIO;
    }
    std::vector<unsigned char> bytes(262144);
    const uint64_t sliceEnd = sliceOffset + sliceSize;
    for (uint64_t at = 0; at < fileSize; ) {
        size_t amount = std::min<uint64_t>(bytes.size(), fileSize - at);
        int error = joinRead(fd, bytes.data(), amount, at);
        if (error) return error;
        if (EVP_DigestUpdate(imgCtx.ptr, bytes.data(), amount) != 1) return EIO;
        uint64_t ovBegin = std::max<uint64_t>(at, sliceOffset);
        uint64_t ovEnd = std::min<uint64_t>(at + amount, sliceEnd);
        if (ovEnd > ovBegin) {
            if (EVP_DigestUpdate(sliceCtx.ptr, bytes.data() + (ovBegin - at), ovEnd - ovBegin) != 1) return EIO;
        }
        at += amount;
    }
    unsigned char imgDigest[32], sliceDigest[32];
    unsigned int imgLen = 0, sliceLen = 0;
    if (EVP_DigestFinal_ex(imgCtx.ptr, imgDigest, &imgLen) != 1 || imgLen != 32 ||
            EVP_DigestFinal_ex(sliceCtx.ptr, sliceDigest, &sliceLen) != 1 || sliceLen != 32) {
        return EIO;
    }
    formatSha256Hex(imgDigest, imageHashOut);
    formatSha256Hex(sliceDigest, sliceHashOut);
    return 0;
}
inline int hashMappedRange(const unsigned char* base, size_t len, std::string& result) {
    EvpMdCtx ctx;
    if (!ctx.ptr || EVP_DigestInit_ex(ctx.ptr, EVP_sha256(), nullptr) != 1) return EIO;
    constexpr size_t kChunk = 16U * 1024U * 1024U;
    size_t at = 0;
    while (at < len) {
        size_t amount = std::min(kChunk, len - at);
        if (EVP_DigestUpdate(ctx.ptr, base + at, amount) != 1) return EIO;
        at += amount;
    }
    unsigned char digest[32];
    unsigned int digestLen = 0;
    if (EVP_DigestFinal_ex(ctx.ptr, digest, &digestLen) != 1 || digestLen != 32) return EIO;
    formatSha256Hex(digest, result);
    return 0;
}
inline int joinHashImageAndSliceMmap(int fd, uint64_t fileSize, uint64_t sliceOffset, uint64_t sliceSize,
        std::string& imageHashOut, std::string& sliceHashOut) {
    if (fileSize == 0 || fileSize > 512 * 1024 * 1024 ||
            sliceOffset > fileSize || sliceSize > fileSize - sliceOffset) {
        return EINVAL;
    }
    void* map = ::mmap(nullptr, static_cast<size_t>(fileSize), PROT_READ, MAP_PRIVATE, fd, 0);
    if (map == MAP_FAILED) {
        return joinHashImageAndSlice(fd, fileSize, sliceOffset, sliceSize, imageHashOut, sliceHashOut);
    }
    (void)::madvise(map, static_cast<size_t>(fileSize), MADV_SEQUENTIAL);
    (void)::madvise(map, static_cast<size_t>(fileSize), MADV_WILLNEED);
    const auto* bytes = static_cast<const unsigned char*>(map);
    int imgErr = 0;
    int sliceErr = 0;
    if (sliceOffset == 0 && sliceSize == fileSize) {
        imgErr = hashMappedRange(bytes, static_cast<size_t>(fileSize), imageHashOut);
        if (imgErr == 0) {
            sliceHashOut = imageHashOut;
        }
    } else if (sliceSize >= 262144ULL) {
        std::thread sliceWorker([&]() {
            sliceErr = hashMappedRange(
                bytes + static_cast<size_t>(sliceOffset),
                static_cast<size_t>(sliceSize),
                sliceHashOut);
        });
        imgErr = hashMappedRange(bytes, static_cast<size_t>(fileSize), imageHashOut);
        sliceWorker.join();
    } else {
        imgErr = hashMappedRange(bytes, static_cast<size_t>(fileSize), imageHashOut);
        sliceErr = hashMappedRange(
            bytes + static_cast<size_t>(sliceOffset),
            static_cast<size_t>(sliceSize),
            sliceHashOut);
    }
    ::munmap(map, static_cast<size_t>(fileSize));
    return imgErr ? imgErr : sliceErr;
}
struct JoinSegment {
    uint32_t command, commandSize;
    char name[16];
    uint64_t vmAddress, vmSize, fileOffset, fileSize;
    uint32_t maximumProtection, initialProtection, sections, flags;
};
static_assert(sizeof(JoinSegment) == 72, "LC_SEGMENT_64 ABI");
struct JoinMap {
    uint64_t begin, end, offset, inode;
    unsigned deviceMajor, deviceMinor;
    char permissions[5];
};
inline int joinReadProcessMem(pid_t pid, int& memFd, void* data, size_t size, uint64_t address) {
    auto cursor = static_cast<unsigned char*>(data);
    uint64_t remoteAddr = address;
    size_t remaining = size;
    while (remaining > 0) {
        struct iovec local{cursor, remaining};
        struct iovec remote{reinterpret_cast<void*>(static_cast<uintptr_t>(remoteAddr)), remaining};
        ssize_t count = ::process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (count > 0) {
            cursor += count;
            remoteAddr += static_cast<uint64_t>(count);
            remaining -= static_cast<size_t>(count);
            continue;
        }
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (memFd < 0) {
            memFd = ::open(("/proc/" + std::to_string(pid) + "/mem").c_str(), O_RDONLY | O_CLOEXEC);
            if (memFd < 0) {
                return errno;
            }
        }
        return joinRead(memFd, cursor, remaining, remoteAddr);
    }
    return 0;
}
inline MainImageJoin inspectMainImage(int fd, pid_t pid, uint64_t offset, uint64_t size,
        uintptr_t address, const ApprovedMainVerdict& approved,
        const std::string* precomputedImageHash = nullptr,
        const std::string* precomputedSliceHash = nullptr) {
    MainImageJoin result;
    auto fail = [&](int error) { result.error = error; return result; };
    struct stat before{}, after{};
    struct statvfs mount{};
    if (::fstat(fd, &before) || ::fstatvfs(fd, &mount)) return fail(errno);
    result.mountReadonly = (mount.f_flag & ST_RDONLY) != 0;
    // No file/mount alias proof is implemented here. Never infer it from ro.
    result.backingProven = false;
    if (!S_ISREG(before.st_mode) || before.st_size < 0 || !address ||
            offset > static_cast<uint64_t>(before.st_size) || size < 32 ||
            size > static_cast<uint64_t>(before.st_size) - offset || size > 512 * 1024 * 1024)
        return fail(ENOEXEC);
    uint32_t header[8];
    int error = joinRead(fd, header, sizeof(header), offset);
    if (error) return fail(error);
    if (!isMainExecutable(header[0], header[1], header[3]) ||
            !header[4] || header[4] > 1024 || header[5] > 1024 * 1024 || header[5] > size - 32)
        return fail(ENOEXEC);
    std::vector<unsigned char> commands(header[5]);
    if ((error = joinRead(fd, commands.data(), commands.size(), offset + 32))) return fail(error);
    std::vector<JoinSegment> segments;
    uint64_t preferred = 0;
    bool foundHeader = false;
    size_t at = 0;
    for (uint32_t i = 0; i < header[4]; ++i) {
        uint32_t command[2];
        if (commands.size() - at < 8) return fail(ENOEXEC);
        std::memcpy(command, commands.data() + at, sizeof(command));
        if (command[1] < 8 || command[1] % 8 || command[1] > commands.size() - at) return fail(ENOEXEC);
        if (command[0] == 0x19) {
            JoinSegment segment{};
            if (command[1] < sizeof(segment)) return fail(ENOEXEC);
            std::memcpy(&segment, commands.data() + at, sizeof(segment));
            if (segment.sections > 4096 || command[1] != sizeof(segment) + segment.sections * 80 ||
                    segment.fileSize > segment.vmSize || segment.fileOffset > size ||
                    segment.fileSize > size - segment.fileOffset ||
                    segment.vmAddress > INT64_MAX || segment.vmSize > INT64_MAX - segment.vmAddress ||
                    segment.fileOffset % 4096 || segment.vmAddress % 4096 ||
                    segment.initialProtection & ~7U) return fail(ENOEXEC);
            if (segment.fileSize) {
                if (!segment.fileOffset) {
                    if (foundHeader || segment.fileSize < 32 + commands.size()) return fail(ENOEXEC);
                    foundHeader = true; preferred = segment.vmAddress;
                }
                segments.push_back(segment);
            }
        }
        at += command[1];
    }
    if (at != commands.size() || !foundHeader || segments.empty() || preferred > address) return fail(ENOEXEC);
    uint64_t slide = address - preferred;
    int mapsFd = openProcMapsFd(pid);
    if (mapsFd < 0) return fail(EIO);
    struct Close { int fd; ~Close() { if (fd >= 0) ::close(fd); } };
    Close closeMaps{mapsFd};
    int memory = -1;
    Close closeMem{-1};
    Close closePagemap{
        result.mountReadonly
            ? ::open(("/proc/" + std::to_string(pid) + "/pagemap").c_str(), O_RDONLY | O_CLOEXEC)
            : -1
    };
    std::vector<JoinMap> maps;
    bool useIoctl = procmapQuerySupported().load(std::memory_order_relaxed);
    bool loadedFallbackMaps = false;
    auto loadFallbackMaps = [&]() -> int {
        if (loadedFallbackMaps) return 0;
        std::ifstream stream("/proc/" + std::to_string(pid) + "/maps");
        std::string line;
        while (std::getline(stream, line)) {
            JoinMap map{};
            unsigned long begin, end, mapOffset;
            unsigned long long inode;
            if (std::sscanf(line.c_str(), "%lx-%lx %4s %lx %x:%x %llu", &begin, &end,
                    map.permissions, &mapOffset, &map.deviceMajor, &map.deviceMinor, &inode) != 7) continue;
            map.begin = begin; map.end = end; map.offset = mapOffset; map.inode = inode;
            maps.push_back(map);
        }
        if (!stream.eof()) return EIO;
        loadedFallbackMaps = true;
        return 0;
    };
    JoinMap cachedMap{};
    bool hasCachedMap = false;
    thread_local std::vector<unsigned char> disk(262144), loaded(262144);
    MapFileIdentity mapId{};
    for (const auto& segment : segments) {
        if (slide > INT64_MAX - segment.vmAddress || segment.fileSize > INT64_MAX - segment.vmAddress - slide)
            return fail(ENOEXEC);
        uint64_t begin = segment.vmAddress + slide, end = begin + segment.fileSize;
        for (const auto& previous : segments) {
            if (&previous == &segment) break;
            uint64_t other = previous.vmAddress + slide;
            if (begin < other + previous.fileSize && other < end) return fail(ENOEXEC);
        }
        for (uint64_t cursor = begin; cursor < end; ) {
            if (!hasCachedMap || cursor < cachedMap.begin || cursor >= cachedMap.end) {
                hasCachedMap = false;
                if (useIoctl) {
                    xsim_procmap_query q{};
                    const auto qres = procmapQueryFd(mapsFd, cursor, 0, q);
                    if (qres == ProcmapQueryResult::Found) {
                        cachedMap.begin = q.vma_start;
                        cachedMap.end = q.vma_end;
                        cachedMap.offset = q.vma_offset;
                        cachedMap.inode = q.inode;
                        cachedMap.deviceMajor = q.dev_major;
                        cachedMap.deviceMinor = q.dev_minor;
                        cachedMap.permissions[0] = (q.vma_flags & kProcmapQueryVmaReadable) ? 'r' : '-';
                        cachedMap.permissions[1] = (q.vma_flags & kProcmapQueryVmaWritable) ? 'w' : '-';
                        cachedMap.permissions[2] = (q.vma_flags & kProcmapQueryVmaExecutable) ? 'x' : '-';
                        cachedMap.permissions[3] = (q.vma_flags & kProcmapQueryVmaShared) ? 's' : 'p';
                        cachedMap.permissions[4] = '\0';
                        hasCachedMap = true;
                    } else if (qres == ProcmapQueryResult::Unsupported) {
                        useIoctl = false;
                    }
                }
                if (!useIoctl) {
                    if ((error = loadFallbackMaps())) return fail(error);
                    auto map = std::find_if(maps.begin(), maps.end(), [&](const JoinMap& item) {
                        return cursor >= item.begin && cursor < item.end;
                    });
                    if (map != maps.end()) {
                        cachedMap = *map;
                        hasCachedMap = true;
                    }
                }
            }
            uint32_t protection = segment.initialProtection;
            if (!hasCachedMap || cachedMap.permissions[3] != 'p' ||
                    !mapEntryMatchesFd(fd, before, cachedMap.deviceMajor, cachedMap.deviceMinor, cachedMap.inode, mapId) ||
                    (protection & 1 && cachedMap.permissions[0] != 'r') ||
                    (protection & 2 && cachedMap.permissions[1] != 'w') ||
                    (protection & 4 && cachedMap.permissions[2] != 'x') ||
                    offset + segment.fileOffset + cursor - begin != cachedMap.offset + cursor - cachedMap.begin)
                return fail(ESTALE);
            const uint64_t vmaLimit = std::min<uint64_t>(end, cachedMap.end);
            size_t dirtyPages = 0;
            if (closePagemap.fd >= 0 && (cursor & 4095ULL) == 0 && vmaLimit - cursor >= 4096ULL) {
                const size_t maxPages = static_cast<size_t>(std::min<uint64_t>((vmaLimit - cursor) / 4096ULL, 512ULL));
                uint64_t pmEntries[512];
                const uint64_t pmOff = (cursor / 4096ULL) * sizeof(uint64_t);
                if (joinRead(closePagemap.fd, pmEntries, maxPages * sizeof(uint64_t), pmOff) == 0) {
                    auto isCleanFilePage = [](uint64_t pm) -> bool {
                        constexpr uint64_t kPresent = 1ULL << 63;
                        constexpr uint64_t kSwapped = 1ULL << 62;
                        constexpr uint64_t kFileOrShared = 1ULL << 61;
                        if (pm & kSwapped) return false;
                        if (!(pm & kPresent)) return true;
                        return (pm & kFileOrShared) != 0;
                    };
                    size_t cleanPages = 0;
                    while (cleanPages < maxPages && isCleanFilePage(pmEntries[cleanPages])) {
                        ++cleanPages;
                    }
                    if (cleanPages > 0) {
                        cursor += static_cast<uint64_t>(cleanPages) * 4096ULL;
                        continue;
                    }
                    const size_t dirtyCap = std::min<size_t>(maxPages, disk.size() / 4096ULL);
                    while (dirtyPages < dirtyCap && !isCleanFilePage(pmEntries[dirtyPages])) {
                        ++dirtyPages;
                    }
                } else {
                    ::close(closePagemap.fd);
                    closePagemap.fd = -1;
                }
            }
            size_t amount = dirtyPages > 0
                ? static_cast<size_t>(std::min<uint64_t>(static_cast<uint64_t>(dirtyPages) * 4096ULL, vmaLimit - cursor))
                : static_cast<size_t>(std::min<uint64_t>(disk.size(), vmaLimit - cursor));
            if ((error = joinRead(fd, disk.data(), amount, offset + segment.fileOffset + cursor - begin)) ||
                    (error = joinReadProcessMem(pid, memory, loaded.data(), amount, cursor))) {
                closeMem.fd = memory;
                return fail(error);
            }
            closeMem.fd = memory;
            if (std::memcmp(disk.data(), loaded.data(), amount)) return fail(ESTALE);
            cursor += amount;
        }
        ++result.segments; result.fileBytes += segment.fileSize;
    }
    std::string imageHash, sliceHash;
    if (precomputedImageHash && !precomputedImageHash->empty()) {
        imageHash = *precomputedImageHash;
    } else if ((error = joinHash(fd, 0, before.st_size, imageHash))) {
        return fail(error);
    }
    if (precomputedSliceHash && !precomputedSliceHash->empty()) {
        sliceHash = *precomputedSliceHash;
    } else if (offset == 0 && size == static_cast<uint64_t>(before.st_size)) {
        sliceHash = imageHash;
    } else if ((error = joinHash(fd, offset, size, sliceHash))) {
        return fail(error);
    }
    if (::fstat(fd, &after)) return fail(errno);
    if (before.st_dev != after.st_dev || before.st_ino != after.st_ino || before.st_size != after.st_size ||
            before.st_mtim.tv_sec != after.st_mtim.tv_sec || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
            before.st_ctim.tv_sec != after.st_ctim.tv_sec || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec)
        return fail(ESTALE);
    if (imageHash != approved.imageHash || sliceHash != approved.sliceHash ||
            static_cast<uint64_t>(before.st_size) != approved.fileSize || offset != approved.offset || size != approved.size ||
            std::strlen(approved.verdictHash) != 64 || std::strlen(approved.policyHash) != 64 ||
            std::strlen(approved.validatorHash) != 64) return fail(ENOTSUP);
    result.error = 0; result.verdictMatched = true; return result;
}
}
#endif
