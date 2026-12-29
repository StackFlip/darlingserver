/* Intel Sandbox 300.0 call 12, mode 0x102 only.
 * The caller retains the requesting Process, Thread and saved Darwin subject
 * for request binding; the parent authorization itself uses the operating
 * credential that performs the file operations (see the citations at
 * writePermissionOperating below), never the Darwin subject.
 *
 * XNU xnu-12377.1.9 reference, not a matching kernel build:
 * bsd/vfs/vfs_subr.c:9293-9420,9789-9819,10292-10317.
 */
#ifndef XSIM_SANDBOX_CALL12_HPP
#define XSIM_SANDBOX_CALL12_HPP
#include "xsim-credentials.h"
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/fs.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace XsimSandboxCall12 {
class Descriptor {
    int value_;
public:
    explicit Descriptor(int value = -1) : value_(value) {}
    ~Descriptor() { if (value_ >= 0) close(value_); }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    int get() const { return value_; }
    int release() { int result=value_; value_=-1; return result; }
};

// Negative Darwin errors, never unconverted Linux errno values.
inline int error(int linuxError) {
    switch (linuxError) {
        case EBADF: return -9;
        case ENOENT: return -2;
        case ESRCH: return -3;
        case EACCES: return -13;
        case EMFILE: return -24;
        case ENFILE: return -23;
        case ENOMEM: return -12;
        case EAGAIN: return -35;
        default: return -45; // backend or error semantics not qualified
    }
}

struct Handle { unsigned bytes=128; int type=0; unsigned char data[128]{}; };
static_assert(sizeof(unsigned)==4 && sizeof(int)==4);
inline int handle(int fd, bool connectable, Handle& out, int& mount) {
    out=Handle{};
    char proc[64];
    snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
    // Following this procfs magic link retains the fd's actual f_path. Never
    // feed the readlink text to this operation. AT_HANDLE_CONNECTABLE is 0x2.
    int result=name_to_handle_at(connectable ? AT_FDCWD : fd,
        connectable ? proc : "", reinterpret_cast<file_handle*>(&out), &mount,
        connectable ? AT_SYMLINK_FOLLOW|0x2 : AT_EMPTY_PATH);
    return result ? error(errno) : 0;
}
inline uint64_t u64(const unsigned char* p) { uint64_t v; memcpy(&v,p,8); return v; }
inline uint32_t u32(const unsigned char* p) { uint32_t v; memcpy(&v,p,4); return v; }

constexpr long BTRFS_MAGIC = 0x9123683e;
constexpr long EXT4_MAGIC = 0xef53;
constexpr long XFS_MAGIC = 0x58465342;

inline bool isSupportedFilesystem(long f_type) {
    return f_type == BTRFS_MAGIC || f_type == EXT4_MAGIC || f_type == XFS_MAGIC;
}

// Linux btrfs, ext4 and XFS exportfs encode the dentry's parent under their dentry
// lock. On btrfs only the ordinary filesystem tree (root object ID 5) is
// qualified; on ext4 FILEID_INO32_GEN_PARENT encodes entry + parent ino/gen.
// XFS uses the ext4 layout while its inode numbers fit 32 bits, and otherwise
// 64-bit numbers (type flag 0x80): packed inode, generation, parent inode,
// parent generation.
// A candidate pathname is just a hint. This full parent identity is required.
inline bool matchesParent(
    long f_type,
    const Handle& file, int fm,
    const Handle& parent, int pm,
    const Handle& entry, int em
) {
    if (fm != pm || fm != em) return false;
    if (f_type == BTRFS_MAGIC) {
        return file.type==0x1004e && file.bytes==32 &&
            parent.type==0x4d && parent.bytes==20 &&
            entry.type==0x4d && entry.bytes==20 &&
            u64(file.data+8)==5 && u64(parent.data+8)==5 &&
            u64(file.data+20)==u64(parent.data) &&
            u32(file.data+28)==u32(parent.data+16) &&
            memcmp(file.data,entry.data,20)==0;
    }
    if (f_type == XFS_MAGIC && parent.type==0x81) {
        return (file.type==0x10082 || file.type==0x82) && file.bytes==24 &&
            parent.bytes==12 &&
            entry.type==0x81 && entry.bytes==12 &&
            memcmp(file.data,entry.data,12)==0 &&
            memcmp(file.data+12,parent.data,12)==0;
    }
    if (f_type == EXT4_MAGIC || f_type == XFS_MAGIC) {
        return (file.type==0x10002 || file.type==0x2) && file.bytes==16 &&
            parent.type==1 && parent.bytes==8 &&
            entry.type==1 && entry.bytes==8 &&
            memcmp(file.data,entry.data,8)==0 &&
            memcmp(file.data+8,parent.data,8)==0;
    }
    return false;
}
inline int retainParent(int file, int& result) {
    result=-1;
    struct stat st{}; struct statfs fs{};
    if (fstat(file,&st) || fstatfs(file,&fs)) return error(errno);
    if (!S_ISREG(st.st_mode) || st.st_nlink!=1 || !isSupportedFilesystem(fs.f_type)) return -45;
    char proc[64], path[4096];
    snprintf(proc,sizeof(proc),"/proc/self/fd/%d",file);
    ssize_t size=readlink(proc,path,sizeof(path)-1);
    if (size<=0) return error(errno);
    if (size==ssize_t(sizeof(path)-1)) return -45;
    path[size]=0;
    char* slash=strrchr(path,'/');
    if (!slash || slash==path) return -45;
    *slash=0;
    const char* name=slash+1;
    Descriptor parent(open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NONBLOCK));
    if (parent.get()<0) return -45; // an unavailable hint is not a missing vnode
    // Require a connected, single-link entry. Darwin's cached vnode-parent
    // choice under multiple links or after unlink is outside this subset.
    Descriptor entry(openat(parent.get(),name,O_PATH|O_NOFOLLOW|O_CLOEXEC));
    if (entry.get()<0) return -45;
    Handle pf{}, ff{}, ef{}; int pm=0, fm=0, em=0;
    int code=handle(parent.get(),false,pf,pm);
    if (!code) code=handle(entry.get(),false,ef,em);
    if (!code) code=handle(file,true,ff,fm);
    if (code) return code;
    if (!matchesParent(fs.f_type, ff, fm, pf, pm, ef, em)) return -45;
    struct stat after{};
    if (fstat(file,&after)) return error(errno);
    if (after.st_nlink!=1) return -45;
    result=parent.release();
    return 0;
}

/* The ADD_FILE|ADD_SUBDIRECTORY residual is VWRITE. The authorization must
 * use the credential that performs the file operations, never a separate
 * sandbox-subject credential:
 * XNU xnu-12377.1.9 bsd/vfs/kpi_vfs.c:1676-1684 supplies the operating
 * credential from the current thread (vfs_context_current);
 * bsd/vfs/vfs_subr.c:8987-9009 (vnode_authorize) passes vfs_context_ucred to
 * kauth; :9142-9160 and :9184-9210 evaluate owner and group membership from
 * that same context credential; :9764-9819 maps the residual
 * ADD_FILE|ADD_SUBDIRECTORY rights to VWRITE; :9293-9420
 * (vnode_authorize_posix) evaluates them. On a real system the querying and
 * operating credentials are one process credential. In this environment the
 * subject's file operations run with its Linux thread credential (the
 * container's uid 0), not its Darwin credential (uid/gid 1000): the v79
 * backend used the Darwin subject and denied writes the kernel itself
 * performs (measured raw -13, 2026-10-23). Capture the operating credential
 * through the server's existing process identity:
 * /proc/<pid>/task/<tid>/status holds the thread's real/effective/saved/
 * filesystem UIDs and GIDs, supplementary groups and effective capabilities
 * exactly as the kernel applies them to this thread's file operations.
 */
struct OperatingCredential {
    uint32_t uid[4], gid[4];           /* real, effective, saved, filesystem */
    uint32_t groups[64]; unsigned groupCount;
    uint32_t dacOverride;              /* CAP_DAC_OVERRIDE present in CapEff */
};
inline bool parseGroups(const char* cursor, const char* end, OperatingCredential& out) {
    while(cursor!=end) {
        if(*cursor==' ' || *cursor=='\t') { ++cursor; continue; }
        if(out.groupCount>=sizeof(out.groups)/sizeof(out.groups[0])) return false;
        auto parsed=std::from_chars(cursor,end,out.groups[out.groupCount],10);
        if(parsed.ec!=std::errc{}) return false;
        cursor=parsed.ptr;
        if(cursor!=end && *cursor!=' ' && *cursor!='\t') return false;
        ++out.groupCount;
    }
    return true;
}
inline int captureOperating(long pid, long tid, OperatingCredential& out) {
    out=OperatingCredential{};
    char path[96];
    snprintf(path,sizeof(path),"/proc/%ld/task/%ld/status",pid,tid);
    FILE* file=fopen(path,"re");
    if(!file) return -45;
    // Even a valid list of 64 decimal GIDs can exceed 512 bytes. Parse
    // one complete line and require its terminator before accepting it.
    char* line=nullptr;
    size_t capacity=0;
    ssize_t length;
    bool uidSeen=false,gidSeen=false,capSeen=false,groupsSeen=false;
    while((length=getline(&line,&capacity,file))>0) {
        if(sscanf(line,"Uid:%u%u%u%u",&out.uid[0],&out.uid[1],&out.uid[2],&out.uid[3])==4) uidSeen=true;
        else if(sscanf(line,"Gid:%u%u%u%u",&out.gid[0],&out.gid[1],&out.gid[2],&out.gid[3])==4) gidSeen=true;
        else if(!strncmp(line,"CapEff:",7)) {
            unsigned long long caps=0;
            if(sscanf(line+7,"%llx",&caps)==1) {out.dacOverride=(caps>>1)&1;capSeen=true;}
        } else if(!strncmp(line,"Groups:",7)) {
            if(groupsSeen || line[length-1]!='\n' || !parseGroups(line+7,line+length-1,out)) {
                free(line);
                fclose(file);
                return -45;
            }
            groupsSeen=true;
        }
    }
    bool complete=feof(file) && !ferror(file);
    free(line);
    fclose(file);
    if(!complete||!uidSeen||!gidSeen||!capSeen||!groupsSeen) return -45;
    return 0;
}
inline bool sameOperating(const OperatingCredential& a, const OperatingCredential& b) {
    return !memcmp(&a,&b,sizeof(OperatingCredential));
}
// POSIX VWRITE for the operating credential, mirroring the kernel's own DAC
// decision for this thread's file operations: with CAP_DAC_OVERRIDE the
// operations are permitted; otherwise the ordinary owner/group/other bits
// decide, with filesystem GID plus supplementary groups for membership.
inline int writePermissionOperating(const OperatingCredential& operating, const struct stat& st) {
    uint32_t uid=operating.uid[3];
    if(uid==0 && operating.dacOverride) return 0;
    if(uid==st.st_uid) return st.st_mode&S_IWUSR ? 0 : -13;
    bool group=st.st_mode&S_IWGRP, other=st.st_mode&S_IWOTH;
    if(group==other) return group ? 0 : -13;
    bool member=operating.gid[3]==st.st_gid;
    for(unsigned i=0;i<operating.groupCount&&!member;++i) member=operating.groups[i]==st.st_gid;
    return (member ? group : other) ? 0 : -13;
}
inline bool sameMetadata(const struct stat& a, const struct stat& b) {
    return a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_mode==b.st_mode &&
        a.st_uid==b.st_uid && a.st_gid==b.st_gid && a.st_nlink==b.st_nlink &&
        a.st_ctim.tv_sec==b.st_ctim.tv_sec && a.st_ctim.tv_nsec==b.st_ctim.tv_nsec &&
        a.st_mtim.tv_sec==b.st_mtim.tv_sec && a.st_mtim.tv_nsec==b.st_mtim.tv_nsec;
}
// Non-user extended attributes on fd: 0 none (or only user.*), 1 non-user.* or malformed, -1 unanswerable.
// A size-only flistxattr(fd,NULL,0) is an upper bound, not the list: on
// overlayfs it counts the layer's private trusted.overlay.* names, which the
// buffered call filters out (measured 2026-11-20 on the container root: size
// 44, list empty). Only the buffered list says whether metadata exists that
// this policy does not model; user.* holds guest Darwin xattrs without ACLs.
template<class List>
inline int visibleNonUserXattrs(int fd, List list) {
    std::string names(256, '\0');
    for (;;) {
        ssize_t n=list(fd, names.data(), names.size());
        if (n>=0) {
            size_t total=static_cast<size_t>(n);
            if (total>names.size()) return -1;
            size_t pos=0;
            while (pos<total) {
                const void* nul=std::memchr(names.data()+pos, '\0', total-pos);
                if (!nul) return 1;
                size_t end=static_cast<const char*>(nul)-names.data();
                size_t len=end-pos;
                if (len<=5 || std::memcmp(names.data()+pos, "user.", 5)!=0) return 1;
                pos=end+1;
            }
            return 0;
        }
        if (errno!=ERANGE || names.size()>=65536) return -1;
        names.resize(names.size()*4);
    }
}
inline int visibleNonUserXattrs(int fd) {
    return visibleNonUserXattrs(fd, [](int f, char* b, size_t s){ return flistxattr(f, b, s); });
}
inline int authorizeParent(int parent, long pid, long tid) {
    struct stat before{}, after{}; struct statfs fs{}; struct statvfs mount{};
    OperatingCredential operating{};
    if (captureOperating(pid,tid,operating)) return -45;
    if (fstat(parent,&before) || fstatfs(parent,&fs) || fstatvfs(parent,&mount)) return error(errno);
    if (!S_ISDIR(before.st_mode) || !isSupportedFilesystem(fs.f_type)) return -45;
    if (mount.f_flag&ST_RDONLY) return -30;
    long flags=0;
    if (ioctl(parent,FS_IOC_GETFLAGS,&flags)) return -45;
    // Do not translate Linux flags into invented Darwin immutability answers.
    // The normal btrfs/ext4 directory has EXTENTS (plus optional ext4 htree
    // FS_INDEX_FL) as non-policy filesystem metadata.
    const long allowedFlags = (fs.f_type == EXT4_MAGIC)
        ? long(FS_EXTENT_FL | FS_INDEX_FL)
        : long(FS_EXTENT_FL);
    if (flags & ~allowedFlags) return -45;
    // ACLs, Apple security metadata and other non-user extensions are unmodeled.
    // Refuse even when ordinary mode bits would grant the operation.
    if (visibleNonUserXattrs(parent)!=0) return -45;
    if (fstat(parent,&after)) return error(errno);
    if (!sameMetadata(before,after)) return -35;
    int result=writePermissionOperating(operating,after);
    // The operating credential must be the same one at both ends of the
    // authorization; a change during the request is EAGAIN, not a stale grant.
    OperatingCredential recheck{};
    if (captureOperating(pid,tid,recheck) || !sameOperating(operating,recheck)) return -35;
    return result;
}
}
#endif
