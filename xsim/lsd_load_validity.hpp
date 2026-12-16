/* Bounded lsd main-image compatibility validation. This is not AMFI policy.
 * The caller joins the actual preguest mapping to the frozen v2 crypto proof.
 * VALID is sticky process state; covered writes retire it before they happen.
 * Raw host writes and raw Linux protection changes are outside this backend.
 * Public MAP_FIXED replacement, unmap and remap also do not retire this state.
 * This bounded state is not a general statement of ongoing code integrity.
 */
#ifndef XSIM_LSD_LOAD_VALIDITY_HPP
#define XSIM_LSD_LOAD_VALIDITY_HPP
#include "main_image_join.hpp"
#include <atomic>
#include <mutex>
#include <cstdlib>
#include <spawn.h>
#include <signal.h>
#include <sys/wait.h>
#include <time.h>

namespace Xsim {
constexpr uint32_t signingPrepareWritable = 0x58535752U;
// Pinned from the verified CodeDirectory of the frozen v2 lsd proof (image
// c80519c2, CodeDirectory sha256 ba38a52b...). The at-load validator ACCEPT
// re-authenticates that exact image, so these are the real values for the
// verified mapping, not invented runtime state:
// - identifier "com.apple.lsd" (CodeDirectory identOffset string);
// - teamOffset 0, i.e. no team id. XNU kern_proc.c:3966-3969 answers
//   CS_OPS_TEAMID with ENOENT for an absent string;
// - cdhash: SHA-256 over the CodeDirectory's declared length extent (486
//   bytes), truncated to CS_CDHASH_LEN=20 (XNU bsd/kern/ubc_subr.c:4062-4070,
//   osfmk/kern/cs_blobs.h:142). Computed offline read-only from the canonical
//   image; its full digest equals the frozen proof's codedirectory sha256.
constexpr char lsdIdentifier[] = "com.apple.lsd";
constexpr const char* const lsdTeamId = nullptr;
constexpr unsigned char lsdCdhash[20] = {
    0xba,0x38,0xa5,0x2b,0xfa,0xdf,0x13,0x63,0xae,0x19,
    0x88,0x11,0x0c,0xa9,0xa7,0x1a,0xda,0xe3,0x45,0xf3,
};
class SignedMainValidity {
    mutable std::mutex mutex_;
    bool valid_ = false;
    std::atomic<bool> active_{false};
    std::atomic<uint64_t> minAddr_{UINT64_MAX};
    std::atomic<uint64_t> maxAddr_{0};
    std::vector<std::pair<uint64_t, uint64_t>> ranges_;
    bool overlapsLocked(uint64_t address, uint64_t length) const {
        if (!length) return false;
        if (address > UINT64_MAX - length) return true;
        for (const auto& r : ranges_)
            if (address < r.second && r.first < address + length) return true;
        return false;
    }
public:
    bool mayOverlap(uint64_t address = 0, uint64_t length = UINT64_MAX) const {
        if (!length || !active_.load(std::memory_order_acquire)) return false;
        if (address > UINT64_MAX - length) return true;
        const uint64_t lo = minAddr_.load(std::memory_order_relaxed);
        const uint64_t hi = maxAddr_.load(std::memory_order_relaxed);
        return address < hi && lo < address + length;
    }
    void reset() {
        std::lock_guard lock(mutex_);
        valid_ = false;
        active_.store(false, std::memory_order_release);
        minAddr_.store(UINT64_MAX, std::memory_order_relaxed);
        maxAddr_.store(0, std::memory_order_relaxed);
        ranges_.clear();
    }
    void commit(std::vector<std::pair<uint64_t, uint64_t>> ranges) {
        std::lock_guard lock(mutex_);
        ranges_ = std::move(ranges);
        valid_ = !ranges_.empty();
        if (valid_) {
            uint64_t lo = UINT64_MAX;
            uint64_t hi = 0;
            for (const auto& r : ranges_) {
                if (r.first < lo) lo = r.first;
                if (r.second > hi) hi = r.second;
            }
            minAddr_.store(lo, std::memory_order_relaxed);
            maxAddr_.store(hi, std::memory_order_relaxed);
            active_.store(true, std::memory_order_release);
        } else {
            active_.store(false, std::memory_order_release);
            minAddr_.store(UINT64_MAX, std::memory_order_relaxed);
            maxAddr_.store(0, std::memory_order_relaxed);
        }
    }
    bool valid() const { std::lock_guard lock(mutex_); return valid_; }
    bool invalidate(uint64_t address = 0, uint64_t length = UINT64_MAX) {
        if (!mayOverlap(address, length)) return false;
        std::lock_guard lock(mutex_);
        if (!valid_ || !overlapsLocked(address, length)) return false;
        valid_ = false;
        active_.store(false, std::memory_order_release);
        return true;
    }
    bool prepareWritable(pid_t pid, uint64_t address, uint64_t length) {
        if (!mayOverlap(address, length)) return false;
        std::lock_guard lock(mutex_);
        if (!valid_ || !overlapsLocked(address, length)) return false;
        // Already writable data is not a new writable transition. Failure to
        // prove the entire intersecting interval writable retires validity.
        std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
        std::string line; std::vector<std::pair<uint64_t,uint64_t>> writable;
        while (std::getline(maps,line)) {
            unsigned long begin,end; char permissions[5]{};
            if (std::sscanf(line.c_str(),"%lx-%lx %4s",&begin,&end,permissions)==3 && permissions[1]=='w')
                writable.emplace_back(begin,end);
        }
        if (address > UINT64_MAX-length || !maps.eof()) { valid_=false; active_.store(false, std::memory_order_release); return true; }
        for (const auto& r:ranges_) {
            uint64_t begin=std::max(address,r.first),end=std::min(address+length,r.second);
            if (begin>=end) continue;
            for (const auto& w:writable) if (w.first<=begin && begin<w.second) begin=std::min(end,w.second);
            if (begin<end) { valid_=false; active_.store(false, std::memory_order_release); return true; }
        }
        return false;
    }
};

inline int identityBytes(bool valid, const char* identifier, uint64_t size,
        std::vector<unsigned char>& bytes) {
    bytes.clear();
    if (size<8) return 34; // Darwin ERANGE, kern_proc.c:3950-3952.
    if (!valid) return 22;
    if (!identifier || !*identifier) return 2;
    size_t total=8+std::strlen(identifier)+1;
    bytes.assign(8,0);
    bytes[4]=total>>24; bytes[5]=total>>16; bytes[6]=total>>8; bytes[7]=total;
    if (size<total) return 34;
    bytes.insert(bytes.end(),identifier,identifier+std::strlen(identifier)+1);
    return 0;
}

// XNU bsd/kern/kern_proc.c:3712-3715: CS_OPS_CDHASH requires a buffer of
// exactly CS_CDHASH_LEN (20) bytes, else EINVAL. The answered bytes are the
// cdhash of the verified CodeDirectory (see lsdCdhash above). No verified
// mapping exists for an unscoped target, so it keeps the truthful
// unsupported answer instead of a fabricated hash.
inline int cdhashBytes(bool valid, uint64_t size,
        std::vector<unsigned char>& bytes) {
    bytes.clear();
    if (size != 20) return 22;
    if (!valid) return 45;
    bytes.assign(lsdCdhash, lsdCdhash + sizeof(lsdCdhash));
    return 0;
}

// Exact isolated environment and immutable toolchain from the qualified v2
// capsule. The validator rehashes every tool input, page, special slot, CMS
// and chain. It reports revocation UNKNOWN and does not evaluate time validity.
inline int verifyLsdLoad(int fd, pid_t pid, uint64_t epoch, std::string& output) {
    const char* tc = std::getenv("XSIM_LSD_VALIDATION_TOOLCHAIN");
    if (!tc || tc[0] != '/') return ENOTSUP;
    const char* rootCert = std::getenv("XSIM_APPLE_ROOT_CERT");
    if (!rootCert || rootCert[0] != '/') return ENOTSUP;
    const char* directory=std::getenv("XSIM_LSD_VALIDATION_DIRECTORY");
    if (!directory || directory[0]!='/') return ENOTSUP;
    struct stat st{}; if (::stat(directory,&st) || !S_ISDIR(st.st_mode)) return ENOTSUP;
    std::string toolchain = tc;
    std::string manifest=toolchain+"/snapshot.json", hash;
    int manifestFD=::open(manifest.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (manifestFD<0) return errno;
    int error=::fstat(manifestFD,&st) ? errno : joinHash(manifestFD,0,st.st_size,hash);
    ::close(manifestFD);
    if (error || hash!="69d8458f78577f9c07d72ea2e12afc92f1708489395062cfd8f53a2ed7d605fc") return ENOTSUP;
    std::string image="/proc/"+std::to_string(::getpid())+"/fd/"+std::to_string(fd);
    output=std::string(directory)+"/load-"+std::to_string(pid)+"-"+std::to_string(epoch)+".stdout.json";
    std::vector<std::string> args={toolchain+"/lib/native/ld-linux-x86-64.so.2","--library-path",toolchain+"/lib/native",
        toolchain+"/bin/python3.12","-S","-B","-P",toolchain+"/tools/validate_apple_software_signing_v2.py",
        "--image",image,"--root",rootCert,
        "--evaluation-time","2026-10-20T15:52:37.504747+00:00","--toolchain-manifest",manifest,"--representation","standalone-file"};
    std::vector<std::string> environment={"LC_ALL=C","PYTHONUTF8=1","PYTHONCOERCECLOCALE=0","PYTHONHASHSEED=0",
        "PYTHONHOME="+toolchain,"PYTHONPATH="+toolchain+":"+toolchain+"/lib/python3.12/site-packages",
        "OPENSSL_CONF="+toolchain+"/config/openssl.cnf","OPENSSL_MODULES="+toolchain+"/lib/native"};
    std::vector<char*> argv,envp;
    for (auto& a:args) { argv.push_back(a.data()); }
    argv.push_back(nullptr);
    for (auto& e:environment) { envp.push_back(e.data()); }
    envp.push_back(nullptr);
    posix_spawn_file_actions_t actions;
    if ((error=::posix_spawn_file_actions_init(&actions))) return error;
    error=::posix_spawn_file_actions_addopen(&actions,1,output.c_str(),O_WRONLY|O_CREAT|O_EXCL,0600);
    std::string stderrPath=output+".stderr";
    if (!error) error=::posix_spawn_file_actions_addopen(&actions,2,stderrPath.c_str(),O_WRONLY|O_CREAT|O_EXCL,0600);
    pid_t child=-1;
    if (!error) error=::posix_spawn(&child,argv[0],&actions,nullptr,argv.data(),envp.data());
    ::posix_spawn_file_actions_destroy(&actions);
    if (error) return error;
    int status=0; timespec start{},now{}; ::clock_gettime(CLOCK_MONOTONIC,&start);
    while (true) {
        pid_t waited=::waitpid(child,&status,WNOHANG);
        if (waited==child) return WIFEXITED(status) && WEXITSTATUS(status)==0 ? 0 : ENOTSUP;
        if (waited<0 && errno!=EINTR) return errno;
        ::clock_gettime(CLOCK_MONOTONIC,&now);
        if (now.tv_sec-start.tv_sec>=60) {
            ::kill(child,SIGKILL); while (::waitpid(child,&status,0)<0 && errno==EINTR) {}
            return ETIMEDOUT;
        }
        ::usleep(20000);
    }
}
}
#endif
