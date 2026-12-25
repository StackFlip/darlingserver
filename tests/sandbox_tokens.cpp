// Host C++17 test. Link with -Wl,--wrap=getrandom,--wrap=fopen.
#include "sandbox_tokens.hpp"
#include "sandbox_token_path.hpp"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <string_view>

using namespace XsimTokens;
using XsimSandboxCall12::OperatingCredential;
using XsimSandboxCall12::captureOperating;

// Deterministic inputs, including refusal paths that are impractical to
// reproduce with system entropy or the caller's real supplementary groups.
namespace Fixture {
uint64_t nonce=0;
bool failRandom=false;
std::string status, recheck;
unsigned opens=0;
}
extern "C" ssize_t __wrap_getrandom(void* out,size_t size,unsigned) {
    if(Fixture::failRandom) return -1;
    assert(size>=sizeof(Fixture::nonce));
    ++Fixture::nonce;
    memset(out,0,size);
    memcpy(out,&Fixture::nonce,sizeof(Fixture::nonce));
    return size;
}
extern "C" FILE* __wrap_fopen(const char* path,const char* mode) {
    using namespace Fixture;
    const auto pid=std::to_string(getpid());
    assert(path=="/proc/"+pid+"/task/"+pid+"/status");
    assert(!strcmp(mode,"re"));
    auto& text=(++opens==2 && !recheck.empty()) ? recheck : status;
    return fmemopen(text.data(),text.size(),"r");
}

static constexpr Identity issuer{1,1}, alice{2,1}, bob{3,1};
static int issue(Service& service,Identity from,std::string& token,uint64_t now=0,
                 Identity target={},Refusal* why=nullptr,bool publish=true) {
    return service.issue(from,target,target.birth!=0,"com.apple.app-sandbox.read","/test",
        target.birth ? 0x10000 : 0,now,true,[&](const std::string& value) {
            token=value;
            return publish;
        },why);
}
static int consume(Service& service,Identity owner,const std::string& token,uint64_t& handle,
                   uint64_t now=0,Refusal* why=nullptr,bool publish=true) {
    return service.consume(owner,token,now,[&](uint64_t value) {
        handle=value;
        return publish;
    },nullptr,why);
}
static void check(const Refusal& why,std::string_view reason,size_t count,size_t total) {
    assert(why.reason && why.reason==reason && why.count==count && why.total==total);
}

static void testCopyoutAndBinding() {
    Service service(2,2);
    std::string token,other;
    uint64_t failed=0,first=0,second=0;
    Refusal why;
    assert(issue(service,issuer,token,0,alice,nullptr,false)==-14);
    assert(consume(service,alice,token,first)==-22);
    service.retire(alice.birth);
    assert(issue(service,issuer,token)==0);
    assert(issue(service,issuer,other,0,alice)==0);
    assert(consume(service,bob,other,first)==-13);
    assert(consume(service,alice,token,failed,0,nullptr,false)==-14);
    assert(service.release(alice,failed)==-22);
    assert(consume(service,bob,token,first)==0 && first==failed+1);
    assert(consume(service,bob,token,second)==0 && second==first+1);
    assert(consume(service,bob,token,failed,0,&why)==-12);
    check(why,"quota_owner",2,2);
    assert(consume(service,alice,other,failed,0,&why)==-12);
    check(why,"quota_total",0,2);
    assert(service.release(alice,first)==-13);
    assert(service.release(bob,first)==0 && service.release(bob,first)==-22);
    assert(consume(service,alice,other,first)==0);
    service.retire(bob.birth);
    assert(service.release(bob,second)==-22 && consume(service,bob,token,second)==-22);
    assert(service.release(alice,first)==0);
    assert(consume(service,alice,other,first)==0); // release does not revoke
    assert(issue(service,issuer,token,600000)==0); // no stale failed/retired expiry entries
}

static void testSharedToken() {
    // A service that got a token without a target hands it on to its extension,
    // as for a thumbnail. Each of them may use it.
    Service service(2,4);
    std::string token;
    uint64_t first=0,second=0;
    assert(issue(service,issuer,token)==0);
    assert(consume(service,alice,token,first)==0);
    assert(consume(service,bob,token,second)==0 && second!=first);
    // Each has its own reference, and the end of one does not touch the other's.
    assert(service.release(alice,second)==-13);
    service.retire(alice.birth);
    assert(service.release(alice,first)==-22 && service.release(bob,second)==0);
    // The token ends with its first user, so that forgotten ones do not add up.
    assert(consume(service,bob,token,second)==-22);
    assert(issue(service,issuer,token)==0 && consume(service,alice,token,first)==0);
    assert(consume(service,bob,token,second)==0);
    service.retire(bob.birth);
    assert(consume(service,alice,token,second)==0);
}

static void testThrowingCopyout() {
    struct Fault {};
    Service service(1,1);
    std::string token;
    uint64_t handle=0;
    try {
        service.issue(issuer,alice,true,"com.apple.app-sandbox.read","/test",0x10000,0,true,
                      [](const std::string&) -> bool { throw Fault{}; });
        assert(false);
    } catch(const Fault&) {}
    assert(issue(service,issuer,token)==0);
    try {
        service.consume(alice,token,0,[](uint64_t) -> bool { throw Fault{}; });
        assert(false);
    } catch(const Fault&) {}
    service.retire(alice.birth);
    assert(consume(service,bob,token,handle)==0 && handle==2);
}

static void testExpiryAndRetirement() {
    Service service(1,3);
    std::string late,early,other;
    uint64_t old=0,live=0;
    Refusal why;
    // Service entry can be out of timestamp order across callers.
    assert(issue(service,issuer,late,100,alice)==0);
    assert(issue(service,{1,2},other,100,{},&why)==-12);
    check(why,"quota_issuer",1,1);
    assert(issue(service,bob,early,10)==0);
    service.retire(bob.birth); // issuer retirement does not revoke an unbound token
    assert(consume(service,alice,early,old,600009)==0);
    assert(consume(service,alice,early,live,600010)==-22);
    assert(issue(service,bob,other,600010,{2,2})==0);
    assert(consume(service,alice,late,live,600010,&why)==-12);
    check(why,"quota_owner",1,1);
    assert(consume(service,{2,2},other,live,600010)==0); // full owner identity
    assert(service.release(alice,old)==0); // handle outlives record
    assert(consume(service,alice,late,old,600099)==0);
    service.retire(alice.birth);
    assert(service.release(alice,old)==-22 && service.release({2,2},live)==-22);
    assert(consume(service,alice,late,live,600099)==-22);
    assert(consume(service,{2,2},other,live,600099)==-22);
    assert(issue(service,issuer,late,600100)==0);
}

static void testRandomFailures() {
    std::string token,other;
    Refusal why;
    Fixture::failRandom=true;
    Service invalid;
    assert(issue(invalid,issuer,token,0,{},&why)==-12);
    check(why,"epoch",0,0);
    Fixture::failRandom=false;
    Service service;
    Fixture::failRandom=true;
    assert(issue(service,issuer,token,0,{},&why)==-12);
    check(why,"random",0,0);
    Fixture::failRandom=false;
    assert(issue(service,issuer,token)==0);
    --Fixture::nonce;
    assert(issue(service,bob,other,0,{},&why)==-12);
    check(why,"collision",0,1);
}

static void testDefaultLimits() {
    Service service;
    Refusal why;
    std::string token;
    uint64_t handle=0;
    for(uint64_t birth=1;birth<=16;++birth) {
        for(unsigned i=0;i<2048;++i) {
            assert(issue(service,{birth},token)==0);
            assert(consume(service,{birth},token,handle)==0);
        }
        assert(issue(service,{birth},token,0,{},&why)==-12);
        check(why,"quota_issuer",2048,birth*2048);
    }
    assert(issue(service,{17},token,0,{},&why)==-12);
    check(why,"quota_total",0,32768);
    for(uint64_t birth=17;birth<32768;++birth) service.retire(birth);
    for(uint64_t birth=1;birth<=16;++birth) service.retire(birth);
    assert(issue(service,{17},token,600000)==0);
}

static void testGroups() {
    using namespace Fixture;
    const std::string prefix="Uid:\t1 2 3 4\nGid:\t5 6 7 8\nCapEff:\t0000000000000002\n";
    OperatingCredential c{};
    auto capture=[&](const std::string& groups) {
        status=prefix+groups;
        opens=0;
        int code=captureOperating(getpid(),getpid(),c);
        assert(opens==1);
        return code;
    };
    assert(capture("Groups:\t1 42 4294967295 \n")==0);
    assert(c.uid[3]==4 && c.gid[3]==8 && c.dacOverride==1);
    assert(c.groupCount==3 && c.groups[1]==42 && c.groups[2]==UINT32_MAX);
    assert(capture("Groups:\t\n")==0 && c.groupCount==0);
    assert(capture("")==-45 && capture("Groups: 1\nGroups: 2\n")==-45);
    for(auto bad: {"1 2","1 4294967296\n","18446744073709551616\n","-1\n","+1\n","5x\n","1 2 junk\n"})
        assert(capture(std::string("Groups: ")+bad)==-45);
    std::string line="Groups:\t";
    for(int i=0;i<64;++i) line+="4294967295 ";
    assert(line.size()>512 && capture(line+"\n")==0 && c.groupCount==64 && c.groups[63]==UINT32_MAX);
    assert(capture(line+"0\n")==-45 && capture(line+"junk\n")==-45 && capture(line)==-45);

    // A denied traversal still rechecks the credential and detects changes.
    std::string normalized;
    status=prefix+"Groups: 1\n";
    opens=0;
    assert(authorizePath(getpid(),getpid(),"","/..",normalized)==-13 && opens==2);
    opens=0;
    recheck=prefix+"Groups: 2\n";
    assert(authorizePath(getpid(),getpid(),"","/..",normalized)==-35 && opens==2);
}

// A file check asks two questions: the sandbox's, and with these flags also
// the one of the file's permission bits.
static void testFilePermissions() {
    using namespace Fixture;
    char dir[]="/tmp/xsim-sandbox-XXXXXX";
    assert(mkdtemp(dir));
    const std::string root=dir, file=root+"/file", locked=root+"/locked", link=root+"/link";
    for(auto& path: {file,locked}) {
        int fd=open(path.c_str(),O_CREAT|O_WRONLY|O_CLOEXEC,0600);
        assert(fd>=0 && !close(fd));
    }
    assert(!chmod(locked.c_str(),0400) && !symlink("file",link.c_str()));
    const std::string uid=std::to_string(geteuid()), gid=std::to_string(getegid());
    auto as=[&](const std::string& u) {
        status="Uid:\t"+u+" "+u+" "+u+" "+u+"\nGid:\t"+gid+" "+gid+" "+gid+" "+gid+"\nCapEff:\t0000000000000000\nGroups:\t\n";
        recheck.clear();
    };
    auto check=[&](const std::string& path,bool write) {
        return checkPathPermission(getpid(),getpid(),"",path,write);
    };
    as(uid);
    assert(check(file,false)==0 && check(file,true)==0 && check(root,true)==0);
    assert(check(locked,false)==0);
    if(geteuid()) assert(check(locked,true)==1);
    // Missing below a file, and missing for reading, are denials. A link is no
    // canonical path, so there is no answer.
    assert(check(file+"/x",true)==1 && check(root+"/none",false)==1);
    assert(check(link,true)<0 && check("relative",true)==1);
    // The prefix is a request about links and no directory of its own.
    assert(check("/.nofollow"+file,true)==0 && check("/.nofollow",false)==1);
    std::string normalized;
    assert(authorizePath(getpid(),getpid(),"","/.nofollow"+file,normalized,true)==0 && normalized==file);
    assert(authorizePath(getpid(),getpid(),root,"/.nofollow/file",normalized)==0 && normalized==file);
    // Another user has no access to a directory with mode 0700.
    as(std::to_string(geteuid()+1));
    status.replace(status.find("Gid:"),std::string::npos,"Gid:\t1 1 1 "+std::to_string(getegid()+1)+"\nCapEff:\t0\nGroups:\t\n");
    assert(check(file,false)==1);
    for(auto& path: {file,locked,link}) assert(!unlink(path.c_str()));
    assert(!rmdir(dir));
}

static void testIssuingClasses() {
    // An app hands its own files to Apple's services. The path check already
    // limits these classes to files that the issuer can use itself.
    assert(anyoneMayIssue("com.apple.app-sandbox.read") && anyoneMayIssue("com.apple.app-sandbox.read-write"));
    for(auto klass: {"com.apple.sandbox.container","com.apple.sandbox.system-container","com.apple.webkit.extension.mach",
                     "com.apple.webkit.extension.iokit","com.apple.tcc.kTCCServiceCamera","com.apple.app-sandbox.executable",""})
        assert(!anyoneMayIssue(klass));
    assert(supportedClass("com.apple.Pasteboard-readonly") && !anyoneMayIssue("com.apple.Pasteboard-readonly"));
    // QuickLook hands files to its thumbnail service with this class.
    assert(anyoneMayIssue("com.apple.quicklook.readonly") && supportedClass("com.apple.quicklook.readonly"));
}

static void testIssuingFlags() {
    // CANONICAL (0x2) with NOFOLLOW (0x20), as FileProvider sends them for a
    // thumbnail. The path walk never follows links, so they need nothing more.
    assert(validFlags(0x22,false) && validFlags(0x20,false) && validFlags(0x32,false) && validFlags(0x10022,true));
    // PREFIXMATCH (0x4) and unknown bits stay refused.
    for(uint64_t flags: {0x4ULL,0x8ULL,0x26ULL,0x80ULL,0x4022ULL,0x20022ULL}) assert(!validFlags(flags,false));
}

int main() {
    testFilePermissions();
    testIssuingClasses();
    testIssuingFlags();
    testCopyoutAndBinding();
    testSharedToken();
    testThrowingCopyout();
    testExpiryAndRetirement();
    testRandomFailures();
    testDefaultLimits();
    testGroups();
    puts("PASS: sandbox token accounting, expiry, rollback and operating credentials");
}
