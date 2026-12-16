/* SpringBoard joins the same bounded at-load validation used by lsd.
 * Pins come from the CMS-authenticated original CodeDirectory; no platform,
 * enforcement, entitlement, revocation or ongoing-integrity claim is added.
 */
#ifndef XSIM_SPRINGBOARD_LOAD_VALIDITY_HPP
#define XSIM_SPRINGBOARD_LOAD_VALIDITY_HPP
#include "installd_load_validity.hpp"
namespace Xsim {
inline const ApprovedMainVerdict approvedSpringBoardLoadMain{"e16fd0529d4bc80fe5a8180e8274a6704167cfe241583f6495f0aef5b612aadb","1d2d89475069b3b30ec5c7bb84204f9df0dde7036d853dd10c062742283a1d34","0d1e93ae8fa2fb72180509498a719a4df5e63cf05b0c5fc25741d587cc31cb19","8fe9a63510f8403c5568c634c3580353fe593888ad183dc009492b8f995fb936","a1b8ace9cd5a5b6a2ae5f94a8d1a0e362fa5f41809edba9ba888a3dafb1fad93",265616,16384,109776};
constexpr char springboardIdentifier[] = "com.apple.springboard";
constexpr unsigned char springboardCdhash[20] = {0x78,0x3f,0xe5,0x6d,0x39,0xfc,0xe5,0x66,0x88,0xe5,0x4a,0x44,0x27,0x52,0xd4,0xf2,0x22,0x7f,0x98,0x96};
inline int springboardCdhashBytes(bool valid, uint64_t size, std::vector<unsigned char>& bytes) {
    bytes.clear();
    if (size != 20) return 22;
    if (!valid) return 45;
    bytes.assign(springboardCdhash, springboardCdhash + sizeof(springboardCdhash));
    return 0;
}
inline int verifySpringBoardLoad(int fd, pid_t pid, uint64_t epoch, std::string& output) {
    const char* tc = std::getenv("XSIM_SPRINGBOARD_VALIDATION_TOOLCHAIN");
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
    if (error || hash!="e4ebfaa9d0c147a580fbd32d3bee52208cffd59897a748d84ad53849b9a5d86d") return ENOTSUP;
    std::string image="/proc/"+std::to_string(::getpid())+"/fd/"+std::to_string(fd);
    output=std::string(directory)+"/load-"+std::to_string(pid)+"-"+std::to_string(epoch)+".stdout.json";
    const char* runtimeRoot=std::getenv("XSIM_LSD_RUNTIME_ROOT");
    if (!runtimeRoot || runtimeRoot[0]!='/') return ENOTSUP;
    std::string bundle=std::string(runtimeRoot)+"/System/Library/CoreServices/SpringBoard.app";
    std::vector<std::string> args={toolchain+"/lib/native/ld-linux-x86-64.so.2","--library-path",toolchain+"/lib/native",
        toolchain+"/bin/python3.12","-S","-B","-P",toolchain+"/tools/validate_springboard_signing.py",
        "--image",image,"--root",rootCert,
        "--evaluation-time","2026-10-20T15:52:37.504747+00:00","--toolchain-manifest",manifest,"--representation","springboard-bundle",
        "--info-plist",bundle+"/Info.plist","--code-resources",bundle+"/_CodeSignature/CodeResources"};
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
