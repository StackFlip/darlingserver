/* Trusted preparation catalog, AT_LOAD only; no ongoing integrity claim.
 * Catalog generation and publication selectors are frozen build inputs.
 */
#pragma once
#include "lsd_load_validity.hpp"
#include "startup_binding.hpp"
#include <sstream>
#include <memory>

#ifndef XSIM_CATALOG_PATH
#define XSIM_CATALOG_PATH ""
#define XSIM_CATALOG_SHA ""
#endif
namespace Xsim {
struct CatalogRecord {
    std::string image, slice, cdhash, identifier, team, verdict, policy, validator;
    uint64_t fileSize=0, offset=0, size=0, codeLimit=0;
    ApprovedMainVerdict approved() const {
        return {image.c_str(),slice.c_str(),verdict.c_str(),policy.c_str(),validator.c_str(),fileSize,offset,size};
    }
};
inline bool catalogHex(const std::string& s, size_t n) {
    return s.size()==n && s.find_first_not_of("0123456789abcdef")==std::string::npos;
}
class SignatureCatalog {
public:
    std::string generation;
    std::vector<CatalogRecord> records;
    SignatureCatalog() {
        int fd=::open(XSIM_CATALOG_PATH,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
        if(fd<0) return;
        struct stat st{}; std::string hash;
        bool good=!fstat(fd,&st) && S_ISREG(st.st_mode) && !(st.st_mode&0222) &&
            st.st_size>0 && st.st_size<4*1024*1024 && !joinHash(fd,0,st.st_size,hash) && hash==XSIM_CATALOG_SHA;
        std::string bytes(good ? st.st_size : 0,'\0');
        if(good) good=!joinRead(fd,bytes.data(),bytes.size(),0);
        ::close(fd); if(!good) return;
        std::istringstream stream(bytes); std::string line;
        if(!std::getline(stream,line) || line.rfind("XSIM_CATALOG_V1\t",0)!=0) return;
        generation=line.substr(16); if(!catalogHex(generation,64)) {generation.clear();return;}
        std::vector<CatalogRecord> parsed;
        while(std::getline(stream,line)) {
            if(line.size()>4096) {generation.clear();return;}
            std::vector<std::string> f; std::istringstream fields(line); std::string value;
            while(std::getline(fields,value,'\t')) f.push_back(value);
            if(f.size()!=12 || !catalogHex(f[0],64)||!catalogHex(f[1],64)||!catalogHex(f[6],40)||
                !catalogHex(f[9],64)||!catalogHex(f[10],64)||!catalogHex(f[11],64)||f[7].empty()) {generation.clear();return;}
            CatalogRecord r; r.image=f[0];r.slice=f[1];r.cdhash=f[6];r.identifier=f[7];r.team=f[8]=="-"?"":f[8];
            r.verdict=f[9];r.policy=f[10];r.validator=f[11];
            try {
                auto number=[](const std::string& s) { if(s.empty()||s.find_first_not_of("0123456789")!=std::string::npos) throw 1;
                    size_t n; auto v=std::stoull(s,&n); if(n!=s.size()) throw 1; return v; };
                r.fileSize=number(f[2]);r.offset=number(f[3]);r.size=number(f[4]);r.codeLimit=number(f[5]);
            } catch(...) {generation.clear();return;}
            if(r.offset>r.fileSize||r.size>r.fileSize-r.offset||!r.codeLimit||r.codeLimit>r.size) {generation.clear();return;}
            bool duplicate=false;
            for(const auto& prior:parsed) if(prior.image==r.image) {
                if(prior.slice!=r.slice||prior.cdhash!=r.cdhash||prior.identifier!=r.identifier||prior.team!=r.team||
                    prior.fileSize!=r.fileSize||prior.offset!=r.offset||prior.size!=r.size||prior.codeLimit!=r.codeLimit||
                    prior.policy!=r.policy||prior.validator!=r.validator) {generation.clear();return;}
                duplicate=true;
            }
            if(duplicate) continue;
            parsed.push_back(std::move(r));
        }
        records=std::move(parsed);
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
