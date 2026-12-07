/* Trusted preparation catalog, AT_LOAD only; no ongoing integrity claim.
 * Catalog generation and publication selectors are frozen build inputs.
 */
#pragma once
#include "lsd_load_validity.hpp"
#include "startup_binding.hpp"
#include <sstream>
#include <cstdlib>
#include <cstring>
#include <memory>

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
namespace Xsim {
struct BlobSpan {
    uint32_t offset = 0;
    uint32_t length = 0;
    std::string sha256;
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
inline std::string catalogSha256Hex(const uint8_t* data, size_t size) {
    LoaderHash::sha256 state;
    LoaderHash::sha256_init(&state);
    size_t at = 0;
    while (at < size) {
        unsigned chunk = static_cast<unsigned>(std::min<size_t>(65536, size - at));
        LoaderHash::sha256_update(&state, data + at, chunk);
        at += chunk;
    }
    uint8_t digest[32];
    LoaderHash::sha256_finish(&state, digest);
    static const char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint8_t byte : digest) {
        out += hex[byte >> 4];
        out += hex[byte & 15];
    }
    return out;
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

class SignatureCatalog {
public:
    std::string generation;
    std::vector<CatalogRecord> records;
    std::vector<uint8_t> entitlementPack;
    SignatureCatalog() {
        auto parseNumber = [](const std::string& s) -> uint64_t {
            if (s.empty() || s.find_first_not_of("0123456789") != std::string::npos) throw 1;
            size_t n = 0;
            auto v = std::stoull(s, &n);
            if (n != s.size()) throw 1;
            return v;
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
        struct stat st{}; std::string hash;
        bool good=!fstat(fd,&st) && S_ISREG(st.st_mode) && !(st.st_mode&0222) &&
            st.st_size>0 && st.st_size<4*1024*1024 && !joinHash(fd,0,st.st_size,hash) && hash==resolvedCatalogSha;
        std::string bytes(good ? static_cast<size_t>(st.st_size) : 0,'\0');
        if(good) good=!joinRead(fd,bytes.data(),bytes.size(),0);
        ::close(fd); if(!good) return;
        if(catalogSha256Hex(reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size())!=resolvedCatalogSha) return;
        std::istringstream stream(bytes); std::string line;
        if (std::strlen(resolvedEntPath) > 0) {
        if (!std::strlen(resolvedEntSha)) return;
        if (!std::getline(stream, line) || line.size() > 8192 || line.rfind("XSIM_CATALOG_V2\t", 0) != 0) return;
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
        if (catalogSha256Hex(pack.data(), pack.size()) != resolvedEntSha) return;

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
            if (catalogSha256Hex(pack.data() + off, len) != shaStr) return false;
            out = BlobSpan{off, len, shaStr};
            return true;
        };

        std::vector<CatalogRecord> parsed;
        while (std::getline(stream, line)) {
            if (line.empty() || line.size() > 8192 || line.back() == '\t') return;
            std::vector<std::string> f;
            std::istringstream fields(line);
            std::string value;
            while (std::getline(fields, value, '\t')) f.push_back(value);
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
            for (const auto& prior : parsed) if (prior.image == r.image) {
                if (prior.slice != r.slice || prior.cdhash != r.cdhash || prior.identifier != r.identifier ||
                    prior.team != r.team || prior.fileSize != r.fileSize || prior.offset != r.offset ||
                    prior.size != r.size || prior.codeLimit != r.codeLimit || prior.policy != r.policy ||
                    prior.validator != r.validator || prior.slot5 != r.slot5 || prior.slot7 != r.slot7 ||
                    prior.secXml != r.secXml || prior.secDer != r.secDer) return;
                duplicate = true;
            }
            if (duplicate) continue;
            parsed.push_back(std::move(r));
        }
        generation = std::move(gen);
        entitlementPack = std::move(pack);
        records = std::move(parsed);
        } else {
        if(!std::getline(stream,line) || line.rfind("XSIM_CATALOG_V1\t",0)!=0) return;
        std::string gen=line.substr(16); if(!catalogHex(gen,64)) return;
        std::vector<CatalogRecord> parsed;
        while(std::getline(stream,line)) {
            if(line.size()>4096) return;
            std::vector<std::string> f; std::istringstream fields(line); std::string value;
            while(std::getline(fields,value,'\t')) f.push_back(value);
            if(f.size()!=12 || !catalogHex(f[0],64)||!catalogHex(f[1],64)||!catalogHex(f[6],40)||
                !catalogHex(f[9],64)||!catalogHex(f[10],64)||!catalogHex(f[11],64)||f[7].empty()) return;
            CatalogRecord r; r.image=f[0];r.slice=f[1];r.cdhash=f[6];r.identifier=f[7];r.team=f[8]=="-"?"":f[8];
            r.verdict=f[9];r.policy=f[10];r.validator=f[11];
            try {
                r.fileSize=parseNumber(f[2]);r.offset=parseNumber(f[3]);r.size=parseNumber(f[4]);r.codeLimit=parseNumber(f[5]);
            } catch(...) {return;}
            if(r.offset>r.fileSize||r.size>r.fileSize-r.offset||!r.codeLimit||r.codeLimit>r.size) return;
            bool duplicate=false;
            for(const auto& prior:parsed) if(prior.image==r.image) {
                if(prior.slice!=r.slice||prior.cdhash!=r.cdhash||prior.identifier!=r.identifier||prior.team!=r.team||
                    prior.fileSize!=r.fileSize||prior.offset!=r.offset||prior.size!=r.size||prior.codeLimit!=r.codeLimit||
                    prior.policy!=r.policy||prior.validator!=r.validator) return;
                duplicate=true;
            }
            if(duplicate) continue;
            parsed.push_back(std::move(r));
        }
        generation=std::move(gen);
        records=std::move(parsed);
        }
    }
    static const SignatureCatalog& get() {static SignatureCatalog c;return c;}
};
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
    void invalidate(uint64_t at=0,uint64_t size=UINT64_MAX) {std::lock_guard lock(mutex_);if(ranges_.invalidate(at,size)) guarantee_=Guarantee::Invalid;}
    void prepareWritable(pid_t pid,uint64_t at,uint64_t size) {std::lock_guard lock(mutex_);if(ranges_.prepareWritable(pid,at,size)) guarantee_=Guarantee::Invalid;}
    void commitVerified(const CatalogRecord& r,const StartupIdentity& identity,const std::string& generation,
            const MainImageJoin& joined,uintptr_t header) {
        std::lock_guard lock(mutex_);reset();
        if(joined.error||!joined.verdictMatched||!joined.mountReadonly||generation.empty()||!r.codeLimit||header>UINT64_MAX-r.codeLimit) {
            guarantee_=Guarantee::Invalid;return;
        }
        record_=&r;identity_=identity;generation_=generation;
        ranges_.commit({{header,header+r.codeLimit}});guarantee_=Guarantee::AtLoad;
    }
    void bind(int fd,pid_t pid,uint64_t offset,uint64_t size,uintptr_t header,const StartupIdentity& identity) {
        std::lock_guard lock(mutex_);reset();guarantee_=Guarantee::Verifying;
        const auto& catalog=SignatureCatalog::get(); struct stat st{};std::string hash;
        if(catalog.generation.empty()||fstat(fd,&st)||joinHash(fd,0,st.st_size,hash)) {guarantee_=Guarantee::Invalid;return;}
        for(const auto& r:catalog.records) if(r.image==hash) {
            auto joined=inspectMainImage(fd,pid,offset,size,header,r.approved());
            if(joined.error||!joined.verdictMatched||!joined.mountReadonly||header>UINT64_MAX-r.codeLimit) break;
            commitVerified(r,identity,catalog.generation,joined,header);return;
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
