/* Evidence-only join of actual file-backed segments to an approved offline
 * verifier record. This has no platform policy or current-status authority.
 * The owner keeps its authenticated startup/task lock and current-mm witness
 * across this inspection. Read-only mount observation is not backing proof.
 */
#ifndef XSIM_MAIN_IMAGE_JOIN_HPP
#define XSIM_MAIN_IMAGE_JOIN_HPP
#include "loader_sha256.hpp"
#include "map_identity.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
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
inline int joinHash(int fd, uint64_t offset, uint64_t size, std::string& result) {
    if (offset > INT64_MAX || size > 512 * 1024 * 1024 || size > INT64_MAX - offset) return EINVAL;
    LoaderHash::sha256 hash;
    LoaderHash::sha256_init(&hash);
    unsigned char bytes[8192], digest[32];
    for (uint64_t at = 0; at < size; ) {
        size_t amount = std::min<uint64_t>(sizeof(bytes), size - at);
        int error = joinRead(fd, bytes, amount, offset + at);
        if (error) return error;
        LoaderHash::sha256_update(&hash, bytes, amount); at += amount;
    }
    LoaderHash::sha256_finish(&hash, digest);
    static const char hex[] = "0123456789abcdef";
    result.clear(); result.reserve(64);
    for (auto byte : digest) { result += hex[byte >> 4]; result += hex[byte & 15]; }
    return 0;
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
inline MainImageJoin inspectMainImage(int fd, pid_t pid, uint64_t offset, uint64_t size,
        uintptr_t address, const ApprovedMainVerdict& approved) {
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
    if (header[0] != 0xfeedfacf || header[1] != 0x01000007 || header[3] != 2 ||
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
    std::vector<JoinMap> maps;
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
    if (!stream.eof()) return fail(EIO);
    int memory = ::open(("/proc/" + std::to_string(pid) + "/mem").c_str(), O_RDONLY | O_CLOEXEC);
    if (memory < 0) return fail(errno);
    struct Close { int fd; ~Close() { ::close(fd); } } close{memory};
    unsigned char disk[4096], loaded[4096];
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
            auto map = std::find_if(maps.begin(), maps.end(), [&](const JoinMap& item) {
                return cursor >= item.begin && cursor < item.end;
            });
            uint32_t protection = segment.initialProtection;
            if (map == maps.end() || map->permissions[3] != 'p' ||
                    !mapEntryMatchesFd(fd, before, map->deviceMajor, map->deviceMinor, map->inode, mapId) ||
                    (protection & 1 && map->permissions[0] != 'r') ||
                    (protection & 2 && map->permissions[1] != 'w') ||
                    (protection & 4 && map->permissions[2] != 'x') ||
                    offset + segment.fileOffset + cursor - begin != map->offset + cursor - map->begin)
                return fail(ESTALE);
            size_t amount = std::min<uint64_t>({sizeof(disk), end - cursor, map->end - cursor});
            if ((error = joinRead(fd, disk, amount, offset + segment.fileOffset + cursor - begin)) ||
                    (error = joinRead(memory, loaded, amount, cursor))) return fail(error);
            if (std::memcmp(disk, loaded, amount)) return fail(ESTALE);
            cursor += amount;
        }
        ++result.segments; result.fileBytes += segment.fileSize;
    }
    std::string imageHash, sliceHash;
    if ((error = joinHash(fd, 0, before.st_size, imageHash)) ||
            (error = joinHash(fd, offset, size, sliceHash))) return fail(error);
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
