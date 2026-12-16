/* Trusted preparation catalog, AT_LOAD only; no ongoing integrity claim.
 * Catalog generation and publication selectors are frozen build inputs.
 */
#pragma once
#include "lsd_load_validity.hpp"
#include "proc_platform.hpp"
#include "startup_binding.hpp"
#include <openssl/evp.h>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string_view>
#include <unordered_map>

#ifndef XSIM_CATALOG_PATH
#define XSIM_CATALOG_PATH ""
#define XSIM_CATALOG_SHA ""
#endif
#ifndef XSIM_CATALOG_SHA
#define XSIM_CATALOG_SHA ""
#endif
#ifndef XSIM_ENTITLEMENTS_PATH
#define XSIM_ENTITLEMENTS_PATH ""
#define XSIM_ENTITLEMENTS_SHA ""
#endif
#if defined(XSIM_ENTITLEMENTS_PATH) && !defined(XSIM_ENTITLEMENTS_SHA)
#define XSIM_ENTITLEMENTS_SHA ""
#endif
extern "C" void dtape_sq_catalog_changed(void) __attribute__((weak));
namespace Xsim {
struct BlobSpan {
    uint32_t offset = 0;
    uint32_t length = 0;
    std::string sha256;
    mutable uint8_t verified = 0;
    bool operator==(const BlobSpan& other) const {
        return offset == other.offset && length == other.length && sha256 == other.sha256;
    }
    bool operator!=(const BlobSpan& other) const {
        return !(*this == other);
    }
};
struct CatalogRecord {
    std::string image, slice, cdhash, identifier, team, verdict, policy, validator;
    uint64_t fileSize=0, offset=0, size=0, codeLimit=0;
    BlobSpan slot5, slot7, secXml, secDer;
    ApprovedMainVerdict approved() const {
        return {image.c_str(),slice.c_str(),verdict.c_str(),policy.c_str(),validator.c_str(),fileSize,offset,size};
    }
};
inline bool catalogHex(const std::string& s, size_t n) {
    return s.size()==n && s.find_first_not_of("0123456789abcdef")==std::string::npos;
}
inline uint32_t catalogBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}
inline void writeCatalogBe32(unsigned char* p, uint32_t v) {
    p[0] = static_cast<unsigned char>((v >> 24) & 0xffU);
    p[1] = static_cast<unsigned char>((v >> 16) & 0xffU);
    p[2] = static_cast<unsigned char>((v >> 8) & 0xffU);
    p[3] = static_cast<unsigned char>(v & 0xffU);
}
inline std::string catalogSha256HexWithCtx(EVP_MD_CTX* ctx, const uint8_t* data, size_t size) {
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1 ||
            (size > 0 && EVP_DigestUpdate(ctx, data, size) != 1)) {
        return {};
    }
    uint8_t digest[32];
    unsigned int digestLen = 0;
    if (EVP_DigestFinal_ex(ctx, digest, &digestLen) != 1 || digestLen != sizeof(digest)) {
        return {};
    }
    std::string out;
    formatSha256Hex(digest, out);
    return out;
}
inline std::string catalogSha256Hex(const uint8_t* data, size_t size) {
    EvpMdCtx ctx;
    return catalogSha256HexWithCtx(ctx.ptr, data, size);
}
inline constexpr uint32_t kEmptySlot5Len = 189;
inline constexpr const char* kEmptySlot5Sha = "eda0e349a903d27ba3b4d17ddb7364e137bc8292a2457384a8dfa9a663f78802";
inline constexpr uint32_t kEmptySlot7Len = 15;
inline constexpr const char* kEmptySlot7Sha = "1306d4645bb1cd4a611d6da77f4d4bc5fabe70765c7769ef05bcb8d8279aec8d";

inline void selectEntitlementSpan(
        const CatalogRecord& r,
        uint32_t op,
        bool simSectionPolicy,
        const BlobSpan*& span,
        bool& wrapHeader,
        const char*& source) {
    if (op == 7) {
        bool isEmptyStub = (r.slot5.length == kEmptySlot5Len && r.slot5.sha256 == kEmptySlot5Sha);
        if (r.slot5.length > 0 && !isEmptyStub) {
            span = &r.slot5;
            wrapHeader = false;
            source = "slot5";
        } else if (simSectionPolicy && r.secXml.length > 0) {
            span = &r.secXml;
            wrapHeader = true;
            source = "sec_xml";
        } else if (r.slot5.length > 0) {
            span = &r.slot5;
            wrapHeader = false;
            source = "slot5_stub";
        } else {
            span = nullptr;
            wrapHeader = false;
            source = "absent";
        }
        return;
    }
    if (op == 16) {
        bool isEmptyStub = (r.slot7.length == kEmptySlot7Len && r.slot7.sha256 == kEmptySlot7Sha);
        if (r.slot7.length > 0 && !isEmptyStub) {
            span = &r.slot7;
            wrapHeader = false;
            source = "slot7";
        } else if (simSectionPolicy && r.secDer.length > 0) {
            span = &r.secDer;
            wrapHeader = true;
            source = "sec_der";
        } else if (r.slot7.length > 0) {
            span = &r.slot7;
            wrapHeader = false;
            source = "slot7_stub";
        } else {
            span = nullptr;
            wrapHeader = false;
            source = "absent";
        }
        return;
    }
    span = nullptr;
    wrapHeader = false;
    source = "absent";
}

inline int entitlementBlobBytes(
        bool valid,
        uint32_t magic,
        const BlobSpan* span,
        bool wrapHeader,
        const std::vector<uint8_t>& pack,
        uint64_t usersize,
        std::vector<unsigned char>& bytes) {
    bytes.clear();
    if (!valid) return 22; // EINVAL
    if (usersize < 8) return 34; // ERANGE
    if (!span || span->length == 0) {
        bytes.assign(8, 0);
        return 0;
    }
    if (span->offset > pack.size() || span->length > pack.size() - span->offset) {
        return 22;
    }
    if (__atomic_load_n(&span->verified, __ATOMIC_ACQUIRE) != 1) {
        static std::mutex s_verifyMu;
        std::lock_guard<std::mutex> lock(s_verifyMu);
        uint8_t state = span->verified;
        if (state == 0) {
            state = (catalogSha256Hex(pack.data() + span->offset, span->length) == span->sha256) ? 1 : 2;
            __atomic_store_n(&span->verified, state, __ATOMIC_RELEASE);
        }
        if (state != 1) {
            return 22;
        }
    }
    if (wrapHeader && span->length > UINT32_MAX - 8u) {
        return 22;
    }
    uint32_t totalLen = wrapHeader ? (8u + span->length) : span->length;
    if (usersize < totalLen) {
        bytes.assign(8, 0);
        writeCatalogBe32(bytes.data() + 4, totalLen);
        return 34; // ERANGE
    }
    bytes.resize(totalLen);
    if (wrapHeader) {
        writeCatalogBe32(bytes.data(), magic);
        writeCatalogBe32(bytes.data() + 4, totalLen);
        std::memcpy(bytes.data() + 8, pack.data() + span->offset, span->length);
    } else {
        std::memcpy(bytes.data(), pack.data() + span->offset, span->length);
    }
    return 0;
}

inline void seedRoHashCacheFromPinnedIndex(const std::string& generationHex);

class SignatureCatalog {
public:
    std::string generation;
    std::vector<CatalogRecord> records;
    std::unordered_map<uint64_t, std::vector<size_t>> recordsBySize;
    std::vector<uint8_t> entitlementPack;
    SignatureCatalog() {
        auto parseNumber = [](const std::string& s) -> uint64_t {
            if (s.empty() || s.find_first_not_of("0123456789") != std::string::npos) throw 1;
            size_t n = 0;
            auto v = std::stoull(s, &n);
            if (n != s.size()) throw 1;
            return v;
        };
        auto splitTabs = [](std::string_view sv, std::vector<std::string>& out) {
            out.clear();
            size_t pos = 0;
            while (pos < sv.size()) {
                size_t tab = sv.find('\t', pos);
                if (tab == std::string_view::npos) {
                    out.emplace_back(sv.substr(pos));
                    break;
                }
                out.emplace_back(sv.substr(pos, tab - pos));
                pos = tab + 1;
            }
        };
        auto nextLine = [](const std::string& buf, size_t& cursor, std::string& out) -> bool {
            if (cursor >= buf.size()) return false;
            size_t nl = buf.find('\n', cursor);
            if (nl == std::string::npos) {
                out.assign(buf, cursor, buf.size() - cursor);
                cursor = buf.size();
            } else {
                out.assign(buf, cursor, nl - cursor);
                cursor = nl + 1;
            }
            return true;
        };
        const char* envCatalogPath = std::getenv("XSIM_CATALOG_PATH");
        const char* envCatalogSha = std::getenv("XSIM_CATALOG_SHA");
        const char* envEntPath = std::getenv("XSIM_ENTITLEMENTS_PATH");
        const char* envEntSha = std::getenv("XSIM_ENTITLEMENTS_SHA");
        const char* resolvedCatalogPath = (envCatalogPath && *envCatalogPath) ? envCatalogPath : XSIM_CATALOG_PATH;
        const char* resolvedCatalogSha = (envCatalogSha && *envCatalogSha) ? envCatalogSha : XSIM_CATALOG_SHA;
        const char* resolvedEntPath = (envEntPath && *envEntPath) ? envEntPath : XSIM_ENTITLEMENTS_PATH;
        const char* resolvedEntSha = (envEntSha && *envEntSha) ? envEntSha : XSIM_ENTITLEMENTS_SHA;
        if (!std::strlen(resolvedCatalogPath) || !std::strlen(resolvedCatalogSha)) return;
        int fd=::open(resolvedCatalogPath,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
        if(fd<0) return;
        struct stat before{}, after{};
        bool good=!::fstat(fd,&before) && S_ISREG(before.st_mode) && !(before.st_mode&0222) &&
            before.st_size>0 && before.st_size<4*1024*1024;
        std::string bytes(good ? static_cast<size_t>(before.st_size) : 0,'\0');
        if(good) good=!joinRead(fd,bytes.data(),bytes.size(),0);
        if(good) good=!::fstat(fd,&after) &&
            before.st_dev==after.st_dev && before.st_ino==after.st_ino &&
            before.st_size==after.st_size &&
            before.st_mtim.tv_sec==after.st_mtim.tv_sec && before.st_mtim.tv_nsec==after.st_mtim.tv_nsec &&
            before.st_ctim.tv_sec==after.st_ctim.tv_sec && before.st_ctim.tv_nsec==after.st_ctim.tv_nsec;
        ::close(fd); if(!good) return;
        EvpMdCtx spanCtx;
        if(catalogSha256HexWithCtx(spanCtx.ptr, reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size())!=resolvedCatalogSha) return;
        size_t cursor = 0;
        std::string line;
        std::vector<std::string> f;
        f.reserve(24);
        if (std::strlen(resolvedEntPath) > 0) {
        if (!std::strlen(resolvedEntSha)) return;
        if (!nextLine(bytes, cursor, line) || line.size() > 8192 || line.rfind("XSIM_CATALOG_V2\t", 0) != 0) return;
        std::string headerRest = line.substr(16);
        size_t sep = headerRest.find('\t');
        if (sep == std::string::npos || headerRest.find('\t', sep + 1) != std::string::npos) return;
        std::string gen = headerRest.substr(0, sep);
        std::string entSha = headerRest.substr(sep + 1);
        if (!catalogHex(gen, 64) || !catalogHex(entSha, 64) || entSha != resolvedEntSha) return;

        int efd = ::open(resolvedEntPath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (efd < 0) return;
        struct stat est{};
        bool entGood = !fstat(efd, &est) && S_ISREG(est.st_mode) && !(est.st_mode & 0222) &&
            est.st_size > 0 && est.st_size <= 32 * 1024 * 1024;
        std::vector<uint8_t> pack(entGood ? static_cast<size_t>(est.st_size) : 0);
        if (entGood) entGood = !joinRead(efd, pack.data(), pack.size(), 0);
        ::close(efd);
        if (!entGood) return;
        if (catalogSha256HexWithCtx(spanCtx.ptr, pack.data(), pack.size()) != resolvedEntSha) return;

        auto parseSpan = [&](const std::string& offStr, const std::string& lenStr,
                             const std::string& shaStr, BlobSpan& out) -> bool {
            uint64_t off64 = 0, len64 = 0;
            try {
                off64 = parseNumber(offStr);
                len64 = parseNumber(lenStr);
            } catch (...) {
                return false;
            }
            if (off64 > UINT32_MAX || len64 > UINT32_MAX) return false;
            uint32_t off = static_cast<uint32_t>(off64);
            uint32_t len = static_cast<uint32_t>(len64);
            if (len == 0) {
                if (off != 0 || shaStr != "-") return false;
                out = BlobSpan{};
                return true;
            }
            if (!catalogHex(shaStr, 64)) return false;
            if (off > pack.size() || len > pack.size() - off) return false;
            out = BlobSpan{off, len, shaStr};
            return true;
        };

        std::vector<CatalogRecord> parsed;
        std::unordered_map<std::string, size_t> seenByImage;
        while (nextLine(bytes, cursor, line)) {
            if (line.empty() || line.size() > 8192 || line.back() == '\t') return;
            splitTabs(line, f);
            if (f.size() != 24 || !catalogHex(f[0], 64) || !catalogHex(f[1], 64) || !catalogHex(f[6], 40) ||
                !catalogHex(f[9], 64) || !catalogHex(f[10], 64) || !catalogHex(f[11], 64) || f[7].empty()) return;
            CatalogRecord r;
            r.image = f[0]; r.slice = f[1]; r.cdhash = f[6]; r.identifier = f[7];
            r.team = f[8] == "-" ? "" : f[8];
            r.verdict = f[9]; r.policy = f[10]; r.validator = f[11];
            try {
                r.fileSize = parseNumber(f[2]);
                r.offset = parseNumber(f[3]);
                r.size = parseNumber(f[4]);
                r.codeLimit = parseNumber(f[5]);
            } catch (...) {
                return;
            }
            if (r.offset > r.fileSize || r.size > r.fileSize - r.offset || !r.codeLimit || r.codeLimit > r.size) return;
            if (!parseSpan(f[12], f[13], f[14], r.slot5) ||
                !parseSpan(f[15], f[16], f[17], r.slot7) ||
                !parseSpan(f[18], f[19], f[20], r.secXml) ||
                !parseSpan(f[21], f[22], f[23], r.secDer)) return;
            if (r.slot5.length > 0 && (r.slot5.length < 8 ||
                catalogBe32(pack.data() + r.slot5.offset) != 0xfade7171U ||
                catalogBe32(pack.data() + r.slot5.offset + 4) != r.slot5.length)) return;
            if (r.slot7.length > 0 && (r.slot7.length < 8 ||
                catalogBe32(pack.data() + r.slot7.offset) != 0xfade7172U ||
                catalogBe32(pack.data() + r.slot7.offset + 4) != r.slot7.length)) return;
            if (r.secXml.length > 0 && static_cast<uint64_t>(8) + r.secXml.length > 1024u * 1024u) return;
            if (r.secDer.length > 0 && (static_cast<uint64_t>(8) + r.secDer.length > 1024u * 1024u ||
                pack[r.secDer.offset] != 0x70)) return;
            bool duplicate = false;
            auto seenIt = seenByImage.find(r.image);
            if (seenIt != seenByImage.end()) {
                const auto& prior = parsed[seenIt->second];
                if (prior.slice != r.slice || prior.cdhash != r.cdhash || prior.identifier != r.identifier ||
                    prior.team != r.team || prior.fileSize != r.fileSize || prior.offset != r.offset ||
                    prior.size != r.size || prior.codeLimit != r.codeLimit || prior.policy != r.policy ||
                    prior.validator != r.validator || prior.slot5 != r.slot5 || prior.slot7 != r.slot7 ||
                    prior.secXml != r.secXml || prior.secDer != r.secDer) return;
                duplicate = true;
            }
            if (duplicate) continue;
            seenByImage.emplace(r.image, parsed.size());
            parsed.push_back(std::move(r));
        }
        generation = std::move(gen);
        entitlementPack = std::move(pack);
        records = std::move(parsed);
        for (size_t i = 0; i < records.size(); ++i) {
            recordsBySize[records[i].fileSize].push_back(i);
        }
        seedRoHashCacheFromPinnedIndex(generation);
        if (dtape_sq_catalog_changed) dtape_sq_catalog_changed();
        } else {
        if(!nextLine(bytes, cursor, line) || line.rfind("XSIM_CATALOG_V1\t",0)!=0) return;
        std::string gen=line.substr(16); if(!catalogHex(gen,64)) return;
        std::vector<CatalogRecord> parsed;
        std::unordered_map<std::string, size_t> seenByImage;
        while(nextLine(bytes, cursor, line)) {
            if(line.size()>4096) return;
            splitTabs(line, f);
            if(f.size()!=12 || !catalogHex(f[0],64)||!catalogHex(f[1],64)||!catalogHex(f[6],40)||
                !catalogHex(f[9],64)||!catalogHex(f[10],64)||!catalogHex(f[11],64)||f[7].empty()) return;
            CatalogRecord r; r.image=f[0];r.slice=f[1];r.cdhash=f[6];r.identifier=f[7];r.team=f[8]=="-"?"":f[8];
            r.verdict=f[9];r.policy=f[10];r.validator=f[11];
            try {
                r.fileSize=parseNumber(f[2]);r.offset=parseNumber(f[3]);r.size=parseNumber(f[4]);r.codeLimit=parseNumber(f[5]);
            } catch(...) {return;}
            if(r.offset>r.fileSize||r.size>r.fileSize-r.offset||!r.codeLimit||r.codeLimit>r.size) return;
            bool duplicate=false;
            auto seenIt = seenByImage.find(r.image);
            if (seenIt != seenByImage.end()) {
                const auto& prior = parsed[seenIt->second];
                if(prior.slice!=r.slice||prior.cdhash!=r.cdhash||prior.identifier!=r.identifier||prior.team!=r.team||
                    prior.fileSize!=r.fileSize||prior.offset!=r.offset||prior.size!=r.size||prior.codeLimit!=r.codeLimit||
                    prior.policy!=r.policy||prior.validator!=r.validator) return;
                duplicate=true;
            }
            if(duplicate) continue;
            seenByImage.emplace(r.image, parsed.size());
            parsed.push_back(std::move(r));
        }
        generation=std::move(gen);
        records=std::move(parsed);
        for (size_t i = 0; i < records.size(); ++i) {
            recordsBySize[records[i].fileSize].push_back(i);
        }
        seedRoHashCacheFromPinnedIndex(generation);
        if (dtape_sq_catalog_changed) dtape_sq_catalog_changed();
        }
    }
    static const SignatureCatalog& get() {static SignatureCatalog c;return c;}
};
struct RoFileHashKey {
    uint64_t dev, ino;
    int64_t size, mtimSec, mtimNsec, ctimSec, ctimNsec;
    bool operator==(const RoFileHashKey& o) const {
        return dev == o.dev && ino == o.ino && size == o.size &&
               mtimSec == o.mtimSec && mtimNsec == o.mtimNsec &&
               ctimSec == o.ctimSec && ctimNsec == o.ctimNsec;
    }
};
struct RoFileHashKeyHash {
    size_t operator()(const RoFileHashKey& k) const noexcept {
        uint64_t h = 0x9e3779b97f4a7c15ULL;
        auto mix = [&](uint64_t v) { h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2); };
        mix(k.dev); mix(k.ino); mix(static_cast<uint64_t>(k.size));
        mix(static_cast<uint64_t>(k.mtimSec)); mix(static_cast<uint64_t>(k.mtimNsec));
        mix(static_cast<uint64_t>(k.ctimSec)); mix(static_cast<uint64_t>(k.ctimNsec));
        return static_cast<size_t>(h);
    }
};
struct RoSliceHashKey {
    RoFileHashKey file;
    uint64_t offset, size;
    bool operator==(const RoSliceHashKey& o) const {
        return file == o.file && offset == o.offset && size == o.size;
    }
};
struct RoSliceHashKeyHash {
    size_t operator()(const RoSliceHashKey& k) const noexcept {
        uint64_t h = RoFileHashKeyHash{}(k.file);
        auto mix = [&](uint64_t v) { h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2); };
        mix(k.offset); mix(k.size);
        return static_cast<size_t>(h);
    }
};
struct RoHashCacheStore {
    std::mutex mu;
    std::unordered_map<RoFileHashKey, std::string, RoFileHashKeyHash> images;
    std::unordered_map<RoSliceHashKey, std::string, RoSliceHashKeyHash> slices;
    static constexpr size_t kMaxEntries = 16384;
    static RoHashCacheStore& get() {
        static RoHashCacheStore store;
        return store;
    }
};
inline uint32_t roLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
inline uint64_t roLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(p[i]) << (8 * i);
    }
    return v;
}
inline void seedRoHashCacheFromPinnedIndex(const std::string& generationHex) {
    const char* idxPath = std::getenv("XSIM_RO_HASH_INDEX_PATH");
    const char* idxSha = std::getenv("XSIM_RO_HASH_INDEX_SHA");
    if (!idxPath || !*idxPath || !idxSha || !*idxSha) return;
    std::string expectedSha(idxSha);
    if (!catalogHex(expectedSha, 64) || !catalogHex(generationHex, 64)) return;
    int fd = ::open(idxPath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return;
    struct stat before{}, after{};
    bool good = !::fstat(fd, &before) && S_ISREG(before.st_mode) && !(before.st_mode & 0222) &&
        before.st_size >= 64 && before.st_size <= 32 * 1024 * 1024;
    std::vector<uint8_t> bytes(good ? static_cast<size_t>(before.st_size) : 0);
    if (good) good = !joinRead(fd, bytes.data(), bytes.size(), 0);
    if (good) good = !::fstat(fd, &after) &&
        before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
        before.st_size == after.st_size &&
        before.st_mtim.tv_sec == after.st_mtim.tv_sec && before.st_mtim.tv_nsec == after.st_mtim.tv_nsec &&
        before.st_ctim.tv_sec == after.st_ctim.tv_sec && before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
    ::close(fd);
    if (!good) return;
    if (catalogSha256Hex(bytes.data(), bytes.size()) != expectedSha) return;
    if (std::memcmp(bytes.data(), "XSIMROH1", 8) != 0) return;
    if (roLe32(bytes.data() + 8) != 1u || roLe32(bytes.data() + 12) != 0u) return;
    std::string hdrGen;
    formatSha256Hex(bytes.data() + 16, hdrGen);
    if (hdrGen != generationHex) return;
    const uint64_t runtimeRootIno = roLe64(bytes.data() + 48);
    const uint64_t recordCount = roLe64(bytes.data() + 56);
    if (recordCount > (bytes.size() - 64) / 128 || bytes.size() != 64 + static_cast<size_t>(recordCount) * 128) {
        return;
    }
    struct stat rootSt{};
    struct statvfs rootVfs{};
    if (::stat("/ios-mount", &rootSt) != 0 || ::statvfs("/ios-mount", &rootVfs) != 0) return;
    if ((rootVfs.f_flag & ST_RDONLY) == 0 || static_cast<uint64_t>(rootSt.st_ino) != runtimeRootIno) return;
    std::vector<uint64_t> devs{static_cast<uint64_t>(rootSt.st_dev)};
    struct stat appsSt{};
    struct statvfs appsVfs{};
    if (::stat("/var/lib/xsim/overlay/Applications", &appsSt) == 0 &&
            ::statvfs("/var/lib/xsim/overlay/Applications", &appsVfs) == 0 &&
            (appsVfs.f_flag & ST_RDONLY) != 0 &&
            static_cast<uint64_t>(appsSt.st_dev) != devs[0]) {
        devs.push_back(static_cast<uint64_t>(appsSt.st_dev));
    }
    auto& store = RoHashCacheStore::get();
    std::lock_guard<std::mutex> lock(store.mu);
    std::string imgHex, slcHex;
    for (uint64_t i = 0; i < recordCount; ++i) {
        const uint8_t* rec = bytes.data() + 64 + static_cast<size_t>(i) * 128;
        const uint64_t ino = roLe64(rec + 0);
        const int64_t fileSize = static_cast<int64_t>(roLe64(rec + 8));
        const int64_t mtimSec = static_cast<int64_t>(roLe64(rec + 16));
        const int64_t mtimNsec = static_cast<int64_t>(roLe64(rec + 24));
        const int64_t ctimSec = static_cast<int64_t>(roLe64(rec + 32));
        const int64_t ctimNsec = static_cast<int64_t>(roLe64(rec + 40));
        const uint64_t sliceOff = roLe64(rec + 48);
        const uint64_t sliceLen = roLe64(rec + 56);
        formatSha256Hex(rec + 64, imgHex);
        formatSha256Hex(rec + 96, slcHex);
        for (uint64_t dev : devs) {
            RoFileHashKey fk{dev, ino, fileSize, mtimSec, mtimNsec, ctimSec, ctimNsec};
            if (store.images.size() < RoHashCacheStore::kMaxEntries) {
                store.images.emplace(fk, imgHex);
            }
            if (store.slices.size() < RoHashCacheStore::kMaxEntries) {
                store.slices.emplace(RoSliceHashKey{fk, sliceOff, sliceLen}, slcHex);
            }
        }
    }
}
inline int cachedRoImageAndSliceHash(int fd, const struct stat& st, uint64_t offset, uint64_t size,
        std::string& imageHashOut, std::string& sliceHashOut) {
    struct statvfs vfs{};
    const bool isReadonly = (::fstatvfs(fd, &vfs) == 0 && (vfs.f_flag & ST_RDONLY) != 0);
    RoFileHashKey fileKey{
        static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino),
        static_cast<int64_t>(st.st_size),
        static_cast<int64_t>(st.st_mtim.tv_sec), static_cast<int64_t>(st.st_mtim.tv_nsec),
        static_cast<int64_t>(st.st_ctim.tv_sec), static_cast<int64_t>(st.st_ctim.tv_nsec),
    };
    RoSliceHashKey sliceKey{fileKey, offset, size};
    auto& store = RoHashCacheStore::get();
    bool gotImage = false, gotSlice = false;
    if (isReadonly) {
        std::lock_guard<std::mutex> lock(store.mu);
        if (auto it = store.images.find(fileKey); it != store.images.end()) {
            imageHashOut = it->second;
            gotImage = true;
        }
        if (auto sit = store.slices.find(sliceKey); sit != store.slices.end()) {
            sliceHashOut = sit->second;
            gotSlice = true;
        }
        if (gotImage && gotSlice) {
            return 0;
        }
    }
    int err = 0;
    if (gotImage && !gotSlice) {
        if (offset == 0 && size == static_cast<uint64_t>(st.st_size)) {
            sliceHashOut = imageHashOut;
        } else {
            err = joinHash(fd, offset, size, sliceHashOut);
        }
    } else if (isReadonly) {
        err = joinHashImageAndSliceMmap(fd, static_cast<uint64_t>(st.st_size), offset, size, imageHashOut, sliceHashOut);
    } else {
        err = joinHashImageAndSlice(fd, static_cast<uint64_t>(st.st_size), offset, size, imageHashOut, sliceHashOut);
    }
    if (err != 0) return err;
    if (isReadonly) {
        std::lock_guard<std::mutex> lock(store.mu);
        if (!gotImage && store.images.size() < RoHashCacheStore::kMaxEntries) {
            store.images.emplace(fileKey, imageHashOut);
        }
        if (!gotSlice && store.slices.size() < RoHashCacheStore::kMaxEntries) {
            store.slices.emplace(sliceKey, sliceHashOut);
        }
    }
    return 0;
}
struct PrewarmedCatalogHash {
    bool valid = false;
    struct stat st{};
    std::string imageHash;
    std::string sliceHash;
};
inline PrewarmedCatalogHash prewarmCatalogHash(int fd, uint64_t offset, uint64_t size) {
    PrewarmedCatalogHash out;
    if (fd < 0) return out;
    const auto& catalog = SignatureCatalog::get();
    if (catalog.generation.empty() || ::fstat(fd, &out.st) != 0 || out.st.st_size <= 0 ||
            offset > static_cast<uint64_t>(out.st.st_size) ||
            size > static_cast<uint64_t>(out.st.st_size) - offset) {
        return out;
    }
    if (catalog.recordsBySize.find(static_cast<uint64_t>(out.st.st_size)) == catalog.recordsBySize.end()) {
        return out;
    }
    struct statvfs vfs{};
    if (::fstatvfs(fd, &vfs) != 0 || (vfs.f_flag & ST_RDONLY) == 0) {
        return out;
    }
    if (cachedRoImageAndSliceHash(fd, out.st, offset, size, out.imageHash, out.sliceHash) == 0) {
        out.valid = true;
    }
    return out;
}
class CatalogBinding {
public:
    enum class Guarantee { Unbound, Verifying, AtLoad, Invalid, Dead };
private:
    mutable std::recursive_mutex mutex_;
    Guarantee guarantee_=Guarantee::Unbound;
    const CatalogRecord* record_=nullptr;
    StartupIdentity identity_{};
    std::string generation_;
    SignedMainValidity ranges_;
public:
    std::recursive_mutex& mutex() const {return mutex_;}
    void reset() {std::lock_guard lock(mutex_);guarantee_=Guarantee::Unbound;record_=nullptr;generation_.clear();ranges_.reset();}
    bool invalidate(uint64_t at=0,uint64_t size=UINT64_MAX) {
        if (!ranges_.mayOverlap(at,size)) return false;
        std::lock_guard lock(mutex_);
        if (!ranges_.invalidate(at,size)) return false;
        guarantee_=Guarantee::Invalid;
        return true;
    }
    void prepareWritable(pid_t pid,uint64_t at,uint64_t size) {if(!ranges_.mayOverlap(at,size)) return; std::lock_guard lock(mutex_);if(ranges_.prepareWritable(pid,at,size)) guarantee_=Guarantee::Invalid;}
    void commitVerified(const CatalogRecord& r,const StartupIdentity& identity,const std::string& generation,
            const MainImageJoin& joined,uintptr_t header) {
        std::lock_guard lock(mutex_);reset();
        if(joined.error||!joined.verdictMatched||!joined.mountReadonly||generation.empty()||!r.codeLimit||header>UINT64_MAX-r.codeLimit) {
            guarantee_=Guarantee::Invalid;return;
        }
        record_=&r;identity_=identity;generation_=generation;
        ranges_.commit({{header,header+r.codeLimit}});guarantee_=Guarantee::AtLoad;
    }
    void bind(int fd,pid_t pid,uint64_t offset,uint64_t size,uintptr_t header,const StartupIdentity& identity,
            const PrewarmedCatalogHash* prewarmed = nullptr) {
        std::lock_guard lock(mutex_);reset();guarantee_=Guarantee::Verifying;
        const auto& catalog=SignatureCatalog::get(); struct stat st{};
        std::string hash, sliceHash;
        std::unordered_map<uint64_t, std::vector<size_t>>::const_iterator sizeIt;
        if (prewarmed && prewarmed->valid) {
            if (catalog.generation.empty()) { guarantee_=Guarantee::Invalid;return; }
            st = prewarmed->st;
            sizeIt = catalog.recordsBySize.find(static_cast<uint64_t>(st.st_size));
            if (sizeIt == catalog.recordsBySize.end()) { guarantee_=Guarantee::Invalid;return; }
            hash = prewarmed->imageHash;
            sliceHash = prewarmed->sliceHash;
        } else {
            if(catalog.generation.empty()||fstat(fd,&st)||st.st_size<=0||
                    offset>static_cast<uint64_t>(st.st_size)||size>static_cast<uint64_t>(st.st_size)-offset) {
                guarantee_=Guarantee::Invalid;return;
            }
            sizeIt = catalog.recordsBySize.find(static_cast<uint64_t>(st.st_size));
            if(sizeIt == catalog.recordsBySize.end()) {guarantee_=Guarantee::Invalid;return;}
            struct statvfs vfs{};
            if (::fstatvfs(fd, &vfs) != 0 || (vfs.f_flag & ST_RDONLY) == 0) {
                guarantee_=Guarantee::Invalid;return;
            }
            if(cachedRoImageAndSliceHash(fd,st,offset,size,hash,sliceHash)) {guarantee_=Guarantee::Invalid;return;}
        }
        for(size_t idx : sizeIt->second) {
            const auto& r = catalog.records[idx];
            if(r.image==hash) {
                auto joined=inspectMainImage(fd,pid,offset,size,header,r.approved(),&hash,&sliceHash);
                if(joined.error||!joined.verdictMatched||!joined.mountReadonly||header>UINT64_MAX-r.codeLimit) break;
                commitVerified(r,identity,catalog.generation,joined,header);return;
            }
        }
        guarantee_=Guarantee::Invalid;
    }
    const CatalogRecord* current(const StartupIdentity& id,const std::string& generation) const {
        std::lock_guard lock(mutex_);return guarantee_==Guarantee::AtLoad && ranges_.valid() && identity_==id && generation_==generation ? record_:nullptr;
    }
    // Publication is rollout only, never an authorization predicate.
    bool publish(const StartupIdentity& id) const {
#if defined(XSIM_CATALOG_PUBLISH_ALL)
        return current(id, SignatureCatalog::get().generation) != nullptr;
#elif defined(XSIM_CATALOG_PUBLISH_IMAGE)
        auto r = current(id, SignatureCatalog::get().generation);
        return r && r->image == XSIM_CATALOG_PUBLISH_IMAGE;
#else
        (void)id; return false;
#endif
    }
};
}
