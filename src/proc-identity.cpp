/* Registry IDs identify actual processes for this server's lifetime. A
 * Process survives SETEXEC; a newly registered fork gets a distinct ID. */
#include <darlingserver/process.hpp>
#include "../xsim/procmap_query.hpp"
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>
extern "C" int xsim_registered_process_ids(void *context, int32_t pid,
    uint64_t *unique, uint64_t *parent)
{
    auto process=static_cast<DarlingServer::Process *>(context);
    if(!process || process->nsid()!=pid)return -3;
    *unique=process->eternalID();
    if(auto owner=process->parentProcess())*parent=owner->eternalID();
    else *parent=0;
    return *unique ? 0:-3;
}

namespace {
struct ExecMachHeader {
    uint32_t magic, cpu, subtype, type, count, bytes, flags, reserved;
};

int scanExecutableHeader(
    DarlingServer::Process *process,
    uint64_t *addressOut,
    uint32_t *devMajorOut,
    uint32_t *devMinorOut,
    uint64_t *inodeOut,
    ExecMachHeader *headerOut)
{
    uint64_t selected = 0;
    uint32_t selDevMajor = 0, selDevMinor = 0;
    uint64_t selInode = 0;
    ExecMachHeader selHeader{};
    unsigned count = 0;
    bool useFallback = true;

    if (Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
        auto mapsFd = process->cachedProcMapsFd();
        if (mapsFd) {
            useFallback = false;
            uint64_t addr = 0;
            for (;;) {
                Xsim::xsim_procmap_query res{};
                auto q = Xsim::procmapQueryFd(mapsFd->fd(), addr,
                    Xsim::kProcmapQueryCoveringOrNextVma |
                    Xsim::kProcmapQueryVmaReadable |
                    Xsim::kProcmapQueryFileBackedVma,
                    res);
                if (q == Xsim::ProcmapQueryResult::NotFound) break;
                if (q == Xsim::ProcmapQueryResult::Unsupported) {
                    if (Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
                        process->invalidateProcMapsFd(mapsFd);
                    }
                    useFallback = true;
                    break;
                }
                if (++count > 32768) return -45;
                if (res.inode && res.vma_end > res.vma_start && res.vma_end - res.vma_start >= sizeof(ExecMachHeader)) {
                    ExecMachHeader header{};
                    if (!process->readMemory(res.vma_start, &header, sizeof(header))) return -45;
                    if (header.magic == 0xfeedfacf && header.cpu == 0x1000007 && header.type == 2) {
                        if (selected && selected != res.vma_start) return -45;
                        selected = res.vma_start;
                        selDevMajor = res.dev_major;
                        selDevMinor = res.dev_minor;
                        selInode = res.inode;
                        selHeader = header;
                    }
                }
                if (res.vma_end == UINT64_MAX || res.vma_end <= addr) break;
                addr = res.vma_end;
            }
        }
    }

    if (useFallback) {
        selected = 0;
        selDevMajor = 0;
        selDevMinor = 0;
        selInode = 0;
        selHeader = {};
        count = 0;
        const std::string mapsPath = "/proc/" + std::to_string(process->id()) + "/maps";
        std::ifstream maps(mapsPath);
        if (!maps) return -45;
        std::string line;
        while (std::getline(maps, line)) {
            if (++count > 32768) return -45;
            std::istringstream fields(line);
            std::string range, permissions, offset, device;
            uint64_t inode = 0;
            if (!(fields >> range >> permissions >> offset >> device >> inode)) return -45;
            if (!inode || permissions.empty() || permissions[0] != 'r') continue;
            unsigned long long start = 0, end = 0;
            if (std::sscanf(range.c_str(), "%llx-%llx", &start, &end) != 2 ||
                end <= start || end - start < sizeof(ExecMachHeader)) {
                return -45;
            }
            unsigned devMaj = 0, devMin = 0;
            (void)std::sscanf(device.c_str(), "%x:%x", &devMaj, &devMin);
            ExecMachHeader header{};
            if (!process->readMemory(start, &header, sizeof(header))) return -45;
            if (header.magic != 0xfeedfacf || header.cpu != 0x1000007 || header.type != 2) continue;
            if (selected && selected != start) return -45;
            selected = start;
            selDevMajor = devMaj;
            selDevMinor = devMin;
            selInode = inode;
            selHeader = header;
        }
        if (!maps.eof()) return -45;
    }

    if (!selected || process->isDead()) return -45;
    *addressOut = selected;
    if (devMajorOut) *devMajorOut = selDevMajor;
    if (devMinorOut) *devMinorOut = selDevMinor;
    if (inodeOut) *inodeOut = selInode;
    if (headerOut) *headerOut = selHeader;
    return 0;
}
} // namespace

/* Darling's registered host-dyld list can omit the simulator main image.
 * Read the actual calling Process's file-backed VM mappings instead. A
 * unique live MH_EXECUTE header is required; unavailable/ambiguous metadata
 * is ENOTSUP. No on-disk UUID or caller-supplied image address is trusted. */
extern "C" int xsim_registered_executable_header(void *context,int32_t pid,
    uint64_t *address)
{
    auto process=static_cast<DarlingServer::Process *>(context);
    if(!process||process->nsid()!=pid||process->isDead())return -3;
    return scanExecutableHeader(process, address, nullptr, nullptr, nullptr, nullptr);
}

extern "C" int xsim_registered_executable_uuid(void *context, int32_t pid,
    uint8_t uuid[16])
{
    auto process = static_cast<DarlingServer::Process *>(context);
    if (!process || process->nsid() != pid || process->isDead()) return -3;

    DarlingServer::Process::CachedExecUuid cached{};
    if (process->getCachedExecUuid(cached) &&
        Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
        if (auto mapsFd = process->cachedProcMapsFd()) {
            Xsim::xsim_procmap_query q{};
            auto qres = Xsim::procmapQueryFd(
                mapsFd->fd(),
                cached.header,
                Xsim::kProcmapQueryVmaReadable | Xsim::kProcmapQueryFileBackedVma,
                q);
            if (qres == Xsim::ProcmapQueryResult::Found &&
                q.vma_start == cached.header &&
                q.dev_major == cached.devMajor &&
                q.dev_minor == cached.devMinor &&
                q.inode == cached.inode &&
                !process->isDead()) {
                std::memcpy(uuid, cached.uuid, 16);
                return 0;
            }
            if (qres == Xsim::ProcmapQueryResult::Unsupported &&
                Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
                process->invalidateProcMapsFd(mapsFd);
            }
        }
        process->invalidateCachedExecUuid();
    }

    uint64_t selected = 0;
    uint32_t devMajor = 0, devMinor = 0;
    uint64_t inode = 0;
    ExecMachHeader header{};
    int rc = -1;
    const uint64_t known = static_cast<uint64_t>(process->knownMainHeader());
    if (known != 0 && Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
        if (auto mapsFd = process->cachedProcMapsFd()) {
            Xsim::xsim_procmap_query q{};
            auto qres = Xsim::procmapQueryFd(
                mapsFd->fd(),
                known,
                Xsim::kProcmapQueryVmaReadable | Xsim::kProcmapQueryFileBackedVma,
                q);
            if (qres == Xsim::ProcmapQueryResult::Found &&
                q.vma_start == known &&
                q.vma_end > q.vma_start &&
                q.vma_end - q.vma_start >= sizeof(ExecMachHeader) &&
                process->readMemory(known, &header, sizeof(header)) &&
                header.magic == 0xfeedfacf &&
                header.cpu == 0x1000007 &&
                header.type == 2) {
                selected = known;
                devMajor = q.dev_major;
                devMinor = q.dev_minor;
                inode = q.inode;
                rc = 0;
            }
        }
    }
    if (rc != 0) {
        rc = scanExecutableHeader(process, &selected, &devMajor, &devMinor, &inode, &header);
    }
    if (rc != 0) return rc;
    if (header.count > 4096 || header.bytes > 1048576 || header.bytes < 24) return -45;

    std::vector<uint8_t> cmdBuf(header.bytes);
    if (!process->readMemory(selected + sizeof(header), cmdBuf.data(), cmdBuf.size())) return -45;

    uint32_t consumed = 0;
    bool hasUuid = false;
    uint8_t localUuid[16]{};
    for (uint32_t i = 0; i < header.count; ++i) {
        if (header.bytes - consumed < 8) return -45;
        uint32_t kind = 0, cmdSize = 0;
        std::memcpy(&kind, cmdBuf.data() + consumed, 4);
        std::memcpy(&cmdSize, cmdBuf.data() + consumed + 4, 4);
        if (cmdSize < 8 || cmdSize > header.bytes - consumed) return -45;
        if (kind == 0x1b) {
            if (hasUuid || cmdSize != 24) return -45;
            std::memcpy(localUuid, cmdBuf.data() + consumed + 8, 16);
            hasUuid = true;
        }
        consumed += cmdSize;
    }
    if (!hasUuid) return -45;

    if (inode != 0 && !process->isDead()) {
        DarlingServer::Process::CachedExecUuid toCache{};
        toCache.valid = true;
        toCache.header = selected;
        toCache.devMajor = devMajor;
        toCache.devMinor = devMinor;
        toCache.inode = inode;
        std::memcpy(toCache.uuid, localUuid, 16);
        process->setCachedExecUuid(toCache);
    }
    std::memcpy(uuid, localUuid, 16);
    return 0;
}
