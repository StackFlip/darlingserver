/* Ad-hoc Mach-O LC_CODE_SIGNATURE validator for non-catalog user/helper binaries.
 * Verifies real SHA-256 CodeDirectory page hashes and special slots (-5/-7)
 * against the process-bound Mach-O slice at load time. Sets CS_SIGNED |
 * CS_VALID | CS_ADHOC (0x20000003); never grants CS_PLATFORM_BINARY.
 */
#ifndef XSIM_ADHOC_CODESIGN_HPP
#define XSIM_ADHOC_CODESIGN_HPP

#include "loader_sha256.hpp"
#include "lsd_load_validity.hpp"
#include "main_image_join.hpp"
#include "signature_catalog.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Xsim {

struct AdhocRecord {
    uint32_t statusFlags = 0x20000003U; // CS_SIGNED | CS_VALID | CS_ADHOC
    uint64_t codeLimit = 0;
    std::array<unsigned char, 20> cdhash{};
    std::string identifier;
    std::string team;
    std::vector<uint8_t> slot5;   // raw CSMAGIC_EMBEDDED_ENTITLEMENTS (8-byte header + XML)
    std::vector<uint8_t> slot7;   // raw CSMAGIC_EMBEDDED_DER_ENTITLEMENTS
    std::vector<uint8_t> secXml;  // __TEXT,__entitlements payload
    std::vector<uint8_t> secDer;  // __TEXT,__ents_der payload

    int entitlementBytes(
            uint32_t op,
            bool simSectionPolicy,
            uint64_t usersize,
            std::vector<unsigned char>& bytes,
            const char*& source) const {
        bytes.clear();
        if (usersize < 8) {
            source = "erange";
            return 34; // ERANGE
        }
        const std::vector<uint8_t>* rawBlob = nullptr;
        const std::vector<uint8_t>* rawSec = nullptr;
        uint32_t wrapMagic = 0;
        if (op == 7) {
            if (!slot5.empty()) {
                rawBlob = &slot5;
                source = "adhoc_slot5";
            } else if (simSectionPolicy && !secXml.empty()) {
                rawSec = &secXml;
                wrapMagic = 0xfade7171U;
                source = "adhoc_sec_xml";
            } else {
                source = "absent";
            }
        } else if (op == 16) {
            if (!slot7.empty()) {
                rawBlob = &slot7;
                source = "adhoc_slot7";
            } else if (simSectionPolicy && !secDer.empty()) {
                rawSec = &secDer;
                wrapMagic = 0xfade7172U;
                source = "adhoc_sec_der";
            } else {
                source = "absent";
            }
        } else {
            source = "absent";
        }

        if (!rawBlob && !rawSec) {
            bytes.assign(8, 0);
            return 0;
        }
        uint32_t totalLen = rawBlob
            ? static_cast<uint32_t>(rawBlob->size())
            : static_cast<uint32_t>(8u + rawSec->size());
        if (usersize < totalLen) {
            bytes.assign(8, 0);
            writeCatalogBe32(bytes.data() + 4, totalLen);
            return 34; // ERANGE
        }
        if (rawBlob) {
            bytes.assign(rawBlob->begin(), rawBlob->end());
        } else {
            bytes.resize(totalLen);
            writeCatalogBe32(bytes.data(), wrapMagic);
            writeCatalogBe32(bytes.data() + 4, totalLen);
            std::memcpy(bytes.data() + 8, rawSec->data(), rawSec->size());
        }
        return 0;
    }
};

namespace detail {

inline bool readMachoAdhocString(
        const uint8_t* base,
        size_t len,
        uint32_t off,
        std::string& out) {
    if (off < 44 || off >= len) {
        return false;
    }
    const void* nul = std::memchr(base + off, '\0', len - off);
    if (!nul) {
        return false;
    }
    size_t slen = static_cast<const uint8_t*>(nul) - (base + off);
    if (slen == 0 || slen > 256) {
        return false;
    }
    out.assign(reinterpret_cast<const char*>(base + off), slen);
    return true;
}

inline void sha256Buffer(const uint8_t* data, size_t len, uint8_t out[32]) {
    LoaderHash::sha256 ctx;
    LoaderHash::sha256_init(&ctx);
    size_t at = 0;
    while (at < len) {
        unsigned chunk = static_cast<unsigned>(std::min<size_t>(65536, len - at));
        LoaderHash::sha256_update(&ctx, data + at, chunk);
        at += chunk;
    }
    LoaderHash::sha256_finish(&ctx, out);
}

inline bool verifySpecialHash(
        const uint8_t* cd,
        uint32_t hashOffset,
        uint32_t nSpecialSlots,
        uint32_t slotIndex,
        const std::vector<uint8_t>& blob) {
    if (blob.empty()) {
        if (nSpecialSlots < slotIndex) {
            return true;
        }
        const uint8_t* slot = cd + hashOffset - static_cast<size_t>(slotIndex) * 32;
        for (size_t i = 0; i < 32; ++i) {
            if (slot[i] != 0) {
                return false;
            }
        }
        return true;
    }
    if (nSpecialSlots < slotIndex) {
        return false;
    }
    uint8_t digest[32]{};
    sha256Buffer(blob.data(), blob.size(), digest);
    const uint8_t* expected = cd + hashOffset - static_cast<size_t>(slotIndex) * 32;
    return std::memcmp(digest, expected, 32) == 0;
}

inline bool validateCodeDirectory(
        int fd,
        uint64_t sliceOffset,
        uint32_t dataOff,
        const uint8_t* cd,
        size_t cdLen,
        AdhocRecord& record) {
    if (cdLen < 44 || catalogBe32(cd) != 0xfade0c02U) {
        return false;
    }
    uint32_t declaredLen = catalogBe32(cd + 4);
    uint32_t version = catalogBe32(cd + 8);
    uint32_t flags = catalogBe32(cd + 12);
    uint32_t hashOffset = catalogBe32(cd + 16);
    uint32_t identOffset = catalogBe32(cd + 20);
    uint32_t nSpecialSlots = catalogBe32(cd + 24);
    uint32_t nCodeSlots = catalogBe32(cd + 28);
    uint32_t codeLimit32 = catalogBe32(cd + 32);
    uint8_t hashSize = cd[36];
    uint8_t hashType = cd[37];
    uint8_t pageShift = cd[39];
    if (declaredLen != cdLen || version < 0x20001U || hashType != 2 || hashSize != 32 ||
            pageShift < 12 || pageShift > 16 || nSpecialSlots > 32) {
        return false;
    }
    uint64_t codeLimit = codeLimit32;
    if (version >= 0x20300U && cdLen >= 64) {
        uint64_t limit64 = (static_cast<uint64_t>(catalogBe32(cd + 56)) << 32) |
                           static_cast<uint64_t>(catalogBe32(cd + 60));
        if (limit64 != 0) {
            codeLimit = limit64;
        }
    }
    uint64_t pageBytes = 1ULL << pageShift;
    if (codeLimit == 0 || codeLimit > dataOff || nCodeSlots == 0) {
        return false;
    }
    uint64_t expectedSlots = (codeLimit + pageBytes - 1) / pageBytes;
    if (expectedSlots != nCodeSlots) {
        return false;
    }
    if (hashOffset < 44 || hashOffset > cdLen ||
            static_cast<size_t>(nSpecialSlots) * 32 > hashOffset ||
            static_cast<uint64_t>(nCodeSlots) * 32 > cdLen - hashOffset) {
        return false;
    }
    if (!readMachoAdhocString(cd, cdLen, identOffset, record.identifier)) {
        return false;
    }
    if (version >= 0x20200U && cdLen >= 52) {
        uint32_t teamOffset = catalogBe32(cd + 48);
        if (teamOffset != 0 && !readMachoAdhocString(cd, cdLen, teamOffset, record.team)) {
            return false;
        }
    }
    if (!verifySpecialHash(cd, hashOffset, nSpecialSlots, 5, record.slot5) ||
            !verifySpecialHash(cd, hashOffset, nSpecialSlots, 7, record.slot7)) {
        return false;
    }

    std::vector<uint8_t> pageBuf(static_cast<size_t>(pageBytes));
    uint8_t digest[32]{};
    for (uint32_t slot = 0; slot < nCodeSlots; ++slot) {
        uint64_t pageOff = static_cast<uint64_t>(slot) * pageBytes;
        size_t chunk = static_cast<size_t>(std::min<uint64_t>(pageBytes, codeLimit - pageOff));
        if (joinRead(fd, pageBuf.data(), chunk, sliceOffset + pageOff) != 0) {
            return false;
        }
        sha256Buffer(pageBuf.data(), chunk, digest);
        const uint8_t* expected = cd + hashOffset + static_cast<size_t>(slot) * 32;
        if (std::memcmp(digest, expected, 32) != 0) {
            return false;
        }
    }

    uint8_t fullCdHash[32]{};
    sha256Buffer(cd, cdLen, fullCdHash);
    std::memcpy(record.cdhash.data(), fullCdHash, 20);
    record.codeLimit = codeLimit;
    // Never grant CS_PLATFORM_BINARY (0x04000000); report valid ad-hoc signature.
    record.statusFlags = 0x20000003U | (flags & 0x00020f00U);
    return true;
}

inline bool inspectAdhocMachO(
        int fd,
        pid_t pid,
        uint64_t offset,
        uint64_t size,
        uintptr_t headerAddr,
        AdhocRecord& out) {
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || !headerAddr ||
            offset > static_cast<uint64_t>(st.st_size) || size < 32 ||
            size > static_cast<uint64_t>(st.st_size) - offset ||
            size > 512ULL * 1024 * 1024) {
        return false;
    }
    uint32_t hdr[8]{};
    if (joinRead(fd, hdr, sizeof(hdr), offset) != 0) {
        return false;
    }
    if (hdr[0] != 0xfeedfacfU || hdr[1] != 0x01000007U || hdr[3] != 2U ||
            hdr[4] == 0 || hdr[4] > 4096U || hdr[5] > 1024U * 1024U || hdr[5] > size - 32U) {
        return false;
    }
    // Verify the first mapped page at headerAddr matches fd[offset..] against same inode.
    uint8_t diskHead[4096]{}, memHead[4096]{};
    size_t headCheckLen = static_cast<size_t>(std::min<uint64_t>(4096, size));
    int memFd = ::open(("/proc/" + std::to_string(pid) + "/mem").c_str(), O_RDONLY | O_CLOEXEC);
    if (memFd < 0) {
        return false;
    }
    struct CloseFd { int f; ~CloseFd() { ::close(f); } } closeMem{memFd};
    if (joinRead(fd, diskHead, headCheckLen, offset) != 0 ||
            joinRead(memFd, memHead, headCheckLen, headerAddr) != 0 ||
            std::memcmp(diskHead, memHead, headCheckLen) != 0) {
        return false;
    }

    std::vector<uint8_t> cmds(hdr[5]);
    if (joinRead(fd, cmds.data(), cmds.size(), offset + 32) != 0) {
        return false;
    }

    uint32_t sigOff = 0, sigSize = 0;
    bool foundSig = false;
    size_t at = 0;
    for (uint32_t i = 0; i < hdr[4]; ++i) {
        if (cmds.size() - at < 8) {
            return false;
        }
        uint32_t cmd[2]{};
        std::memcpy(cmd, cmds.data() + at, 8);
        if (cmd[1] < 8 || (cmd[1] % 8) != 0 || cmd[1] > cmds.size() - at) {
            return false;
        }
        if (cmd[0] == 0x19U && cmd[1] >= 72) {
            JoinSegment seg{};
            std::memcpy(&seg, cmds.data() + at, sizeof(seg));
            if (std::strncmp(seg.name, "__TEXT", 16) == 0 && seg.sections <= 4096 &&
                    cmd[1] == sizeof(seg) + static_cast<size_t>(seg.sections) * 80) {
                for (uint32_t s = 0; s < seg.sections; ++s) {
                    const uint8_t* sp = cmds.data() + at + sizeof(seg) + static_cast<size_t>(s) * 80;
                    uint64_t secSize = 0;
                    uint32_t secOff = 0;
                    std::memcpy(&secSize, sp + 40, sizeof(secSize));
                    std::memcpy(&secOff, sp + 48, sizeof(secOff));
                    if (secSize == 0 || secSize > 1024U * 1024U || secOff > size ||
                            secSize > size - secOff) {
                        continue;
                    }
                    if (std::strncmp(reinterpret_cast<const char*>(sp), "__entitlements", 16) == 0) {
                        out.secXml.resize(static_cast<size_t>(secSize));
                        if (joinRead(fd, out.secXml.data(), out.secXml.size(), offset + secOff) != 0) {
                            return false;
                        }
                    } else if (std::strncmp(reinterpret_cast<const char*>(sp), "__ents_der", 16) == 0) {
                        out.secDer.resize(static_cast<size_t>(secSize));
                        if (joinRead(fd, out.secDer.data(), out.secDer.size(), offset + secOff) != 0) {
                            return false;
                        }
                    }
                }
            }
        } else if (cmd[0] == 0x1dU && cmd[1] >= 16) {
            uint32_t link[2]{};
            std::memcpy(link, cmds.data() + at + 8, 8);
            sigOff = link[0];
            sigSize = link[1];
            foundSig = true;
        }
        at += cmd[1];
    }

    if (!foundSig || sigOff < 32 + hdr[5] || sigOff > size ||
            sigSize < 8 || sigSize > size - sigOff || sigSize > 4U * 1024 * 1024) {
        return false;
    }

    std::vector<uint8_t> sigBlob(sigSize);
    if (joinRead(fd, sigBlob.data(), sigBlob.size(), offset + sigOff) != 0) {
        return false;
    }
    uint32_t topMagic = catalogBe32(sigBlob.data());
    uint32_t topLen = catalogBe32(sigBlob.data() + 4);
    if (topLen < 8 || topLen > sigSize) {
        return false;
    }

    const uint8_t* chosenCd = nullptr;
    size_t chosenCdLen = 0;
    unsigned bestRank = 0;
    if (topMagic == 0xfade0cc0U) {
        if (topLen < 12) {
            return false;
        }
        uint32_t count = catalogBe32(sigBlob.data() + 8);
        if (count > (topLen - 12) / 8) {
            return false;
        }
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t slotType = catalogBe32(sigBlob.data() + 12 + i * 8);
            uint32_t slotOff = catalogBe32(sigBlob.data() + 12 + i * 8 + 4);
            if (slotOff < 12 || slotOff > topLen - 8) {
                return false;
            }
            uint32_t subMagic = catalogBe32(sigBlob.data() + slotOff);
            uint32_t subLen = catalogBe32(sigBlob.data() + slotOff + 4);
            if (subLen < 8 || subLen > topLen - slotOff) {
                return false;
            }
            if ((slotType == 0 || (slotType >= 0x1000 && slotType < 0x1005)) &&
                    subMagic == 0xfade0c02U && subLen >= 44) {
                uint8_t ht = sigBlob[slotOff + 37];
                unsigned rank = (ht == 2) ? 3u : (ht == 4 ? 4u : 1u);
                if (rank > bestRank) {
                    bestRank = rank;
                    chosenCd = sigBlob.data() + slotOff;
                    chosenCdLen = subLen;
                }
            } else if (slotType == 5 && subMagic == 0xfade7171U && subLen <= 1024U * 1024U) {
                out.slot5.assign(sigBlob.begin() + slotOff, sigBlob.begin() + slotOff + subLen);
            } else if (slotType == 7 && subMagic == 0xfade7172U && subLen <= 1024U * 1024U) {
                out.slot7.assign(sigBlob.begin() + slotOff, sigBlob.begin() + slotOff + subLen);
            }
        }
    } else if (topMagic == 0xfade0c02U) {
        chosenCd = sigBlob.data();
        chosenCdLen = topLen;
    } else {
        return false;
    }

    if (!chosenCd || !validateCodeDirectory(fd, offset, sigOff, chosenCd, chosenCdLen, out)) {
        return false;
    }
    return true;
}

} // namespace detail

class AdhocBinding {
    mutable std::recursive_mutex mutex_;
    bool valid_ = false;
    AdhocRecord record_{};
    StartupIdentity identity_{};
    SignedMainValidity ranges_;

public:
    std::recursive_mutex& mutex() const { return mutex_; }

    void reset() {
        std::lock_guard lock(mutex_);
        valid_ = false;
        record_ = AdhocRecord{};
        identity_ = StartupIdentity{};
        ranges_.reset();
    }

    bool invalidate(uint64_t at = 0, uint64_t size = UINT64_MAX) {
        if (!ranges_.mayOverlap(at, size)) return false;
        std::lock_guard lock(mutex_);
        if (!ranges_.invalidate(at, size)) return false;
        valid_ = false;
        return true;
    }

    void prepareWritable(pid_t pid, uint64_t at, uint64_t size) {
        if (!ranges_.mayOverlap(at, size)) return;
        std::lock_guard lock(mutex_);
        if (ranges_.prepareWritable(pid, at, size)) {
            valid_ = false;
        }
    }

    bool bind(
            int fd,
            pid_t pid,
            uint64_t offset,
            uint64_t size,
            uintptr_t header,
            const StartupIdentity& identity) {
        std::lock_guard lock(mutex_);
        reset();
        AdhocRecord parsed{};
        if (!detail::inspectAdhocMachO(fd, pid, offset, size, header, parsed) ||
                !parsed.codeLimit || header > UINT64_MAX - parsed.codeLimit) {
            return false;
        }
        record_ = std::move(parsed);
        identity_ = identity;
        ranges_.commit({{header, header + record_.codeLimit}});
        valid_ = true;
        return true;
    }

    const AdhocRecord* current(const StartupIdentity& id) const {
        std::lock_guard lock(mutex_);
        return (valid_ && ranges_.valid() && identity_ == id) ? &record_ : nullptr;
    }
};

} // namespace Xsim

#endif
