#include "startup_binding.hpp"
#include <cassert>
#include <cstdarg>
#include <cstdio>
#include <string>
static std::string target;
static unsigned reads;
extern "C" int __real_open(const char*, int, ...);
extern "C" ssize_t __real_pread(int, void*, size_t, off_t);
extern "C" int __wrap_open(const char* path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap); }
    return __real_open(std::string(path).find("/proc/") == 0 ? target.c_str() : path, flags, mode);
}
extern "C" ssize_t __wrap_pread(int fd, void* p, size_t n, off_t at) {
    ++reads; return __real_pread(fd, p, n, at);
}
#if __aarch64__
static const Elf64_Half hostMachine = EM_AARCH64, otherMachine = EM_X86_64;
#else
static const Elf64_Half hostMachine = EM_X86_64, otherMachine = EM_AARCH64;
#endif
int main(int argc, char** argv) {
    assert(argc == 2);
    target = argv[1];
    int fd = ::open(target.c_str(), O_CREAT|O_TRUNC|O_RDWR, 0600);
    assert(fd >= 0);
    Elf64_Ehdr hdr{};
    memcpy(hdr.e_ident, ELFMAG, SELFMAG); hdr.e_ident[EI_CLASS]=ELFCLASS64;
    hdr.e_ident[EI_DATA]=ELFDATA2LSB; hdr.e_machine=hostMachine; hdr.e_type=ET_EXEC;
    hdr.e_phoff=sizeof(hdr); hdr.e_phentsize=sizeof(Elf64_Phdr); hdr.e_phnum=1;
    assert(write(fd, &hdr, sizeof(hdr)) == sizeof(hdr));
    Elf64_Phdr ph{}; assert(write(fd, &ph, sizeof(ph)) == sizeof(ph));
    std::array<unsigned char,32> hash{}; assert(!Xsim::LoaderPin::digest(fd, hash));
    char hex[65]{}; for (unsigned i=0;i<32;++i) snprintf(hex+2*i,3,"%02x",hash[i]);
    Xsim::LoaderPin pin; assert(!pin.initialize(target.c_str(), hex));
    // The loader is a program of the server's own architecture. Any other is refused.
    std::string otherPath = target + ".other";
    int other = ::open(otherPath.c_str(), O_CREAT|O_TRUNC|O_RDWR, 0600); assert(other >= 0);
    Elf64_Ehdr otherHdr = hdr; otherHdr.e_machine = otherMachine;
    assert(write(other, &otherHdr, sizeof(otherHdr)) == sizeof(otherHdr));
    assert(write(other, &ph, sizeof(ph)) == sizeof(ph));
    std::array<unsigned char,32> otherHash{}; assert(!Xsim::LoaderPin::digest(other, otherHash));
    char otherHex[65]{}; for (unsigned i=0;i<32;++i) snprintf(otherHex+2*i,3,"%02x",otherHash[i]);
    Xsim::LoaderPin otherPin; assert(otherPin.initialize(otherPath.c_str(), otherHex) == ENOEXEC);
    close(other);
    reads=0; assert(!pin.matches(getpid())); assert(reads==0);
    struct stat original{}; assert(!fstat(fd,&original));
    // Timestamp-only change retains the previous answer, but forces full hashing.
    struct timespec changed[2]={original.st_atim,original.st_mtim}; ++changed[1].tv_sec;
    assert(!futimens(fd,changed)); reads=0; assert(!pin.matches(getpid())); assert(reads>0);
    char byte=1; assert(pwrite(fd,&byte,1,sizeof(hdr)+sizeof(ph)-1)==1);
    struct timespec restored[2]={original.st_atim,original.st_mtim};
    assert(!futimens(fd,restored)); reads=0; assert(pin.matches(getpid())==ESTALE); assert(reads>0);
    close(fd);
    assert(!rename(target.c_str(),(target+".old").c_str()));
    fd=::open(target.c_str(),O_CREAT|O_RDWR,0600); assert(fd>=0);
    assert(!ftruncate(fd,sizeof(hdr)+sizeof(ph))); close(fd);
    reads=0; assert(pin.matches(getpid())==ESTALE); assert(reads==0);
    puts("unchanged: zero reads; timestamps: full hash; changed bytes and replacement: refused");
}
