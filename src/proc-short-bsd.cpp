/* Resolve the actual registered target before reading Linux procfs. Namespace
 * IDs, stable starttime and all live threads prevent confusing a loader leader
 * with either another namespace's process or a fully terminated process. */
#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/registry.hpp>
#include <darlingserver/duct-tape.h>
#include <xsim-credentials.h>
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <mutex>
#include <string>
#include <unistd.h>
#include <unordered_map>

namespace {
struct short_bsd {
    uint32_t pid,parent,group,status;
    char command[16];
    uint32_t flags,uid,gid,real_uid,real_gid,saved_uid,saved_gid,reserved;
};
static_assert(sizeof(short_bsd)==64,"published short-BSD process ABI");
struct linux_stat {
    uint32_t pid,parent,pgrp,flags;uint64_t start;
    char state;
    uint8_t command_len;
    char command[16];
};
inline bool is_ascii_space(char c)
{
    return c==' '||c=='\t'||c=='\n'||c=='\r'||c=='\f'||c=='\v';
}
bool read_proc_fd(int fd,char* stack_buf,size_t stack_cap,std::string& overflow,size_t max_bytes,const char*& out_data,size_t& out_len)
{
    size_t total=0;
    while(total+1<stack_cap) {
        ssize_t n=::read(fd,stack_buf+total,stack_cap-1-total);
        if(n<0) {
            if(errno==EINTR)continue;
            return false;
        }
        if(n==0) {
            stack_buf[total]='\0';
            out_data=stack_buf;
            out_len=total;
            return true;
        }
        total+=static_cast<size_t>(n);
    }
    overflow.assign(stack_buf,total);
    char chunk[4096];
    for(;;) {
        ssize_t n=::read(fd,chunk,sizeof(chunk));
        if(n<0) {
            if(errno==EINTR)continue;
            return false;
        }
        if(n==0)break;
        if(overflow.size()+static_cast<size_t>(n)>max_bytes)return false;
        overflow.append(chunk,static_cast<size_t>(n));
    }
    out_data=overflow.c_str();
    out_len=overflow.size();
    return true;
}
bool parse_u32_token(const char* tok,size_t len,uint32_t& out)
{
    if(len==0)return false;
    char buf[32];
    if(len>=sizeof(buf))return false;
    std::memcpy(buf,tok,len);
    buf[len]='\0';
    if(buf[0]<'0'||buf[0]>'9')return false;
    errno=0;
    char* endp=nullptr;
    unsigned long val=std::strtoul(buf,&endp,10);
    if(errno!=0||endp!=buf+len||val>0xffffffffUL)return false;
    out=static_cast<uint32_t>(val);
    return true;
}
bool parse_u64_token(const char* tok,size_t len,uint64_t& out)
{
    if(len==0)return false;
    char buf[32];
    if(len>=sizeof(buf))return false;
    std::memcpy(buf,tok,len);
    buf[len]='\0';
    if(buf[0]<'0'||buf[0]>'9')return false;
    errno=0;
    char* endp=nullptr;
    unsigned long long val=std::strtoull(buf,&endp,10);
    if(errno!=0||endp!=buf+len)return false;
    out=static_cast<uint64_t>(val);
    return true;
}
bool parse_stat_buf(const char* data,size_t len,linux_stat& result)
{
    const char* begin=static_cast<const char*>(std::memchr(data,'(',len));
    if(!begin)return false;
    const char* end=nullptr;
    for(const char* p=data+len;p>begin;) {
        --p;
        if(*p==')'){end=p;break;}
    }
    if(!end||end<=begin)return false;
    const char* pid_p=data;
    while(pid_p<begin&&is_ascii_space(*pid_p))++pid_p;
    const char* pid_end=begin;
    while(pid_end>pid_p&&is_ascii_space(pid_end[-1]))--pid_end;
    if(!parse_u32_token(pid_p,static_cast<size_t>(pid_end-pid_p),result.pid))return false;
    size_t cmd_len=static_cast<size_t>(end-(begin+1));
    size_t copy_len=std::min(cmd_len,sizeof(result.command));
    result.command_len=static_cast<uint8_t>(copy_len);
    if(copy_len)std::memcpy(result.command,begin+1,copy_len);
    const char* p=end+1;
    const char* limit=data+len;
    size_t word_idx=0;
    bool got_state=false,got_parent=false,got_pgrp=false,got_flags=false,got_start=false;
    while(p<limit) {
        while(p<limit&&is_ascii_space(*p))++p;
        if(p>=limit)break;
        const char* tok=p;
        while(p<limit&&!is_ascii_space(*p))++p;
        size_t tlen=static_cast<size_t>(p-tok);
        if(word_idx==0) {
            if(tlen!=1)return false;
            result.state=tok[0];
            got_state=true;
        } else if(word_idx==1) {
            if(!parse_u32_token(tok,tlen,result.parent))return false;
            got_parent=true;
        } else if(word_idx==2) {
            if(!parse_u32_token(tok,tlen,result.pgrp))return false;
            got_pgrp=true;
        } else if(word_idx==6) {
            if(!parse_u32_token(tok,tlen,result.flags))return false;
            got_flags=true;
        } else if(word_idx==19) {
            if(!parse_u64_token(tok,tlen,result.start))return false;
            got_start=true;
            break;
        }
        ++word_idx;
    }
    return got_state&&got_parent&&got_pgrp&&got_flags&&got_start&&result.start!=0;
}
bool read_stat_fd(int fd,linux_stat& result)
{
    char stack_buf[2048];
    std::string overflow;
    const char* data=nullptr;
    size_t len=0;
    if(!read_proc_fd(fd,stack_buf,sizeof(stack_buf),overflow,16384,data,len))return false;
    return parse_stat_buf(data,len,result);
}
bool read_stat_once_fd(int fd,linux_stat& result)
{
    char stack_buf[2048];
    for(;;) {
        ssize_t n=::pread(fd,stack_buf,sizeof(stack_buf)-1,0);
        if(n<0) {
            if(errno==EINTR)continue;
            break;
        }
        if(n>0&&static_cast<size_t>(n)<sizeof(stack_buf)-1) {
            stack_buf[n]='\0';
            return parse_stat_buf(stack_buf,static_cast<size_t>(n),result);
        }
        break;
    }
    if(::lseek(fd,0,SEEK_SET)!=0)return false;
    return read_stat_fd(fd,result);
}
struct ScopedFd {
    int fd=-1;
    explicit ScopedFd(int f):fd(f){}
    ~ScopedFd(){if(fd>=0)::close(fd);}
    ScopedFd(const ScopedFd&)=delete;
    ScopedFd& operator=(const ScopedFd&)=delete;
};
struct PgidCacheKey {
    uint32_t pid=0,pgrp=0;
    uint64_t start=0;
    bool operator==(const PgidCacheKey& o)const{return pid==o.pid&&pgrp==o.pgrp&&start==o.start;}
};
struct PgidCacheKeyHash {
    size_t operator()(const PgidCacheKey& k)const noexcept {
        uint64_t h=0x9e3779b97f4a7c15ULL;
        h^=static_cast<uint64_t>(k.pid)+0x9e3779b97f4a7c15ULL+(h<<6)+(h>>2);
        h^=static_cast<uint64_t>(k.pgrp)+0x9e3779b97f4a7c15ULL+(h<<6)+(h>>2);
        h^=k.start+0x9e3779b97f4a7c15ULL+(h<<6)+(h>>2);
        return static_cast<size_t>(h);
    }
};
std::mutex g_pgid_cache_mu;
std::unordered_map<PgidCacheKey,uint32_t,PgidCacheKeyHash> g_pgid_cache;
bool lookup_cached_darwin_pgid(uint32_t linux_pid,uint64_t start,uint32_t linux_pgrp,uint32_t& out_pgid)
{
    std::lock_guard<std::mutex> lock(g_pgid_cache_mu);
    auto it=g_pgid_cache.find(PgidCacheKey{linux_pid,linux_pgrp,start});
    if(it==g_pgid_cache.end())return false;
    out_pgid=it->second;
    return true;
}
void store_cached_darwin_pgid(uint32_t linux_pid,uint64_t start,uint32_t linux_pgrp,uint32_t darwin_pgid)
{
    if(!darwin_pgid||!start)return;
    std::lock_guard<std::mutex> lock(g_pgid_cache_mu);
    if(g_pgid_cache.size()>=1024)g_pgid_cache.clear();
    g_pgid_cache.emplace(PgidCacheKey{linux_pid,linux_pgrp,start},darwin_pgid);
}
bool read_stat(const char* path,linux_stat& result)
{
    int fd=::open(path,O_RDONLY|O_CLOEXEC);
    if(fd<0)return false;
    bool ok=read_stat_fd(fd,result);
    ::close(fd);
    return ok;
}
bool parse_u32_list(const char* p,const char* end,uint32_t* out,size_t& out_len,size_t cap)
{
    while(p<end) {
        while(p<end&&is_ascii_space(*p))++p;
        if(p>=end)break;
        const char* tok=p;
        while(p<end&&!is_ascii_space(*p))++p;
        uint32_t v=0;
        if(!parse_u32_token(tok,static_cast<size_t>(p-tok),v))break;
        if(out_len>=cap)return false;
        out[out_len++]=v;
    }
    return true;
}
bool namespace_ids(uint32_t pid,uint32_t* ids,size_t& ids_len,uint32_t* groups,size_t& groups_len,size_t cap)
{
    ids_len=0;groups_len=0;
    char path[64];
    std::snprintf(path,sizeof(path),"/proc/%u/status",pid);
    int fd=::open(path,O_RDONLY|O_CLOEXEC);
    if(fd<0)return false;
    char stack_buf[4096];
    std::string overflow;
    const char* data=nullptr;
    size_t len=0;
    bool ok=read_proc_fd(fd,stack_buf,sizeof(stack_buf),overflow,65536,data,len);
    ::close(fd);
    if(!ok)return false;
    bool saw_pid=false,saw_pgid=false;
    const char* cur=data;
    const char* end=data+len;
    while(cur<end) {
        const char* nl=static_cast<const char*>(std::memchr(cur,'\n',static_cast<size_t>(end-cur)));
        const char* line_end=nl?nl:end;
        const char* p=cur;
        while(p<line_end&&is_ascii_space(*p))++p;
        size_t rem=static_cast<size_t>(line_end-p);
        if(rem>=6&&std::memcmp(p,"NSpid:",6)==0&&(rem==6||is_ascii_space(p[6]))) {
            if(!parse_u32_list(p+6,line_end,ids,ids_len,cap))return false;
            saw_pid=true;
        } else if(rem>=7&&std::memcmp(p,"NSpgid:",7)==0&&(rem==7||is_ascii_space(p[7]))) {
            if(!parse_u32_list(p+7,line_end,groups,groups_len,cap))return false;
            saw_pgid=true;
        }
        if(saw_pid&&saw_pgid)break;
        cur=nl?nl+1:end;
    }
    return ids_len>0&&ids[0]==pid&&groups_len==ids_len;
}
int process_status(uint32_t pid,uint32_t& status)
{
    char task_dir[64];
    std::snprintf(task_dir,sizeof(task_dir),"/proc/%u/task",pid);
    DIR* dir=::opendir(task_dir);
    if(!dir)return -3;
    int dfd=::dirfd(dir);
    if(dfd<0){::closedir(dir);return -3;}
    unsigned running=0,sleeping=0,stopped=0,dead=0;
    for(;;) {
        errno=0;
        struct dirent* ent=::readdir(dir);
        if(!ent) {
            int err=errno;
            ::closedir(dir);
            if(err!=0)return -3;
            break;
        }
        const char* name=ent->d_name;
        if(name[0]<'0'||name[0]>'9')continue;
        char rel[64];
        int n=std::snprintf(rel,sizeof(rel),"%s/stat",name);
        if(n<=0||static_cast<size_t>(n)>=sizeof(rel))continue;
        int sfd=::openat(dfd,rel,O_RDONLY|O_CLOEXEC);
        if(sfd<0)continue;
        linux_stat state{};
        bool ok=read_stat_fd(sfd,state);
        ::close(sfd);
        if(!ok)continue;
        switch(state.state) {
        case 'R':++running;break;
        case 'S':case 'D':case 'I':++sleeping;break;
        case 'T':case 't':++stopped;break;
        case 'Z':case 'X':case 'x':++dead;break;
        default: ::closedir(dir);return -45;
        }
    }
    if(running)status=2;
    else if(sleeping)status=3;
    else if(stopped)status=4;
    else if(dead)status=5;
    else return -3;
    return 0;
}
}
int DarlingServer::Process::credentialSnapshot(struct xsim_credentials* out) const
{
    std::shared_lock lock(_rwlock);
    return _dead?-3:dtape_task_credential_snapshot(_dtapeTask,out);
}
/* The registry and parent Process object authenticate the relationship;
 * the task locks below authenticate the two Darwin task generations. */
extern "C" int dtape_task_credential_fork_bind(dtape_task_t*,dtape_thread_t*,dtape_task_t*,uint64_t,uint64_t);
int DarlingServer::Process::bindForkCredential(dtape_thread_t* creator,uint32_t pid,uint64_t token)
{
    auto found=DarlingServer::processRegistry().lookupEntryByNSID(pid);
    if(!found)return -3;
    auto child=*found;
    if(child.get()==this||child->parentProcess().get()!=this)return -1;
    std::shared_lock parentLock(_rwlock);
    std::shared_lock childLock(child->_rwlock);
    if(_dead||child->_dead||_pendingReplacement||child->_pendingReplacement)return -3;
    std::shared_ptr<DarlingServer::Thread> actualCreator;
    for(const auto& [nsid,weak]:_threads) {
        (void)nsid;
        auto thread=weak.lock();
        if(thread&&thread->_dtapeThread==creator){actualCreator=thread;break;}
    }
    if(!actualCreator)return -1;
    // PPid authenticates the process. Linux's per-thread children list also
    // binds this child to the thread that actually executed clone/fork.
    char children_path[96];
    std::snprintf(children_path,sizeof(children_path),"/proc/%ld/task/%ld/children",
                  static_cast<long>(_pid),static_cast<long>(actualCreator->id()));
    int cfd=::open(children_path,O_RDONLY|O_CLOEXEC);
    if(cfd<0)return -45;
    char stack_buf[4096];
    std::string overflow;
    const char* data=nullptr;
    size_t len=0;
    bool ok=read_proc_fd(cfd,stack_buf,sizeof(stack_buf),overflow,262144,data,len);
    ::close(cfd);
    if(!ok)return -45;
    bool isChild=false;
    const char* p=data;
    const char* limit=data+len;
    while(p<limit) {
        while(p<limit&&is_ascii_space(*p))++p;
        if(p>=limit)break;
        char* endp=nullptr;
        long long val=std::strtoll(p,&endp,10);
        if(endp==p)break;
        if(val==static_cast<long long>(child->_pid)){isChild=true;break;}
        p=endp;
    }
    if(!isChild)return -1;
    linux_stat before{},after{};
    char path[64];
    std::snprintf(path,sizeof(path),"/proc/%ld/stat",static_cast<long>(child->_pid));
    if(!read_stat(path,before)||before.parent!=static_cast<uint32_t>(_pid)||
       before.state=='Z'||before.state=='X')return -3;
    /* Registration already selected these Process objects. Recheck procfs
     * around the binding so death/reparenting does not become a new child. */
    if(!read_stat(path,after)||before.start!=after.start||before.parent!=after.parent)return -3;
    return dtape_task_credential_fork_bind(_dtapeTask,creator,child->_dtapeTask,token,child->_watchBirthSequence);
}
extern "C" uint64_t xsim_registered_credential_fork_birth(void* context)
{return static_cast<DarlingServer::Process*>(context)->credentialForkBirth();}
extern "C" int xsim_registered_credential_fork_bind(void* context,dtape_thread_t* creator,uint32_t pid,uint64_t token)
{
    try {
        auto parent=static_cast<DarlingServer::Process*>(context);
        return parent?parent->bindForkCredential(creator,pid,token):-3;
    } catch(const std::bad_alloc&) {return -12;}
    catch(...) {return -45;}
}
static int short_bsd_info(void* context,int32_t pid,uint64_t address,int32_t size)
{
    if(size<64)return -12;
    if(pid<=0)return -3;
    auto caller=static_cast<DarlingServer::Process*>(context);
    if(!caller||caller->isDead())return -3;
    auto found=DarlingServer::processRegistry().lookupEntryByNSID(pid);
    if(!found)return -3;
    auto process=*found;
    if(process->isDead())return -3;
    // Only native procfs work leaves the microthread. Credential lookup
    // below requires the caller's XNU identity and can itself suspend.
    struct Snapshot {
        ScopedFd file{-1};
        linux_stat stat{};
        bool valid = false;
    };
    auto snapshot = std::make_shared<Snapshot>();
    DarlingServer::Thread::runBlocking([snapshot, target = process->id()] {
        char path[64];
        std::snprintf(path,sizeof(path),"/proc/%ld/stat",static_cast<long>(target));
        snapshot->file.fd = ::open(path,O_RDONLY|O_CLOEXEC);
        snapshot->valid = snapshot->file.fd >= 0 && read_stat_once_fd(snapshot->file.fd,snapshot->stat);
    });
    const auto& first = snapshot->stat;
    const auto& stat_guard = snapshot->file;
    linux_stat last{};
    if(!snapshot->valid||first.pid!=static_cast<uint32_t>(process->id()))return -3;
    constexpr size_t kNsCap=32;
    uint32_t ids[kNsCap],groups[kNsCap];
    size_t ids_len=0,groups_len=0;
    bool selfNsLoaded=false,selfNsOk=false;
    auto ensureSelfNs=[&]() -> bool {
        if(!selfNsLoaded) {
            selfNsLoaded=true;
            selfNsOk=namespace_ids(first.pid,ids,ids_len,groups,groups_len,kNsCap)&&
                ids_len>0&&ids[ids_len-1]==static_cast<uint32_t>(pid);
        }
        return selfNsOk;
    };
    short_bsd info{};info.pid=pid;
    if(first.pgrp) {
        if(auto pgProc=DarlingServer::processRegistry().lookupEntryByID(static_cast<pid_t>(first.pgrp));
                pgProc&&!(*pgProc)->isDead()) {
            info.group=static_cast<uint32_t>((*pgProc)->nsid());
        } else {
            uint32_t cached_pgid=0;
            if(lookup_cached_darwin_pgid(first.pid,first.start,first.pgrp,cached_pgid)) {
                info.group=cached_pgid;
            }
        }
    }
    if(!info.group) {
        if(!ensureSelfNs())return -45;
        info.group=groups[groups_len-1];
        if(first.pgrp)store_cached_darwin_pgid(first.pid,first.start,first.pgrp,info.group);
    }
    if(first.parent) {
        if(auto parentProc=process->parentProcess();
                parentProc&&static_cast<uint32_t>(parentProc->id())==first.parent&&!parentProc->isDead()) {
            info.parent=static_cast<uint32_t>(parentProc->nsid());
        } else if(auto regParent=DarlingServer::processRegistry().lookupEntryByID(static_cast<pid_t>(first.parent));
                regParent&&!(*regParent)->isDead()) {
            info.parent=static_cast<uint32_t>((*regParent)->nsid());
        } else {
            if(!ensureSelfNs())return -45;
            uint32_t parents[kNsCap],parent_groups[kNsCap];
            size_t parents_len=0,parent_groups_len=0;
            if(!namespace_ids(first.parent,parents,parents_len,parent_groups,parent_groups_len,kNsCap))return -45;
            if(parents_len==ids_len)info.parent=parents[parents_len-1];
            else if(parents_len>ids_len)return -45;
        }
    }
    if(first.state=='R'||first.state=='S'||first.state=='D'||first.state=='I')info.status=2;
    else if(first.state=='T'||first.state=='t')info.status=4;
    else {
        int result=process_status(first.pid,info.status);if(result)return result;
    }
    struct xsim_credentials credentials{};
    int result=process->credentialSnapshot(&credentials);if(result)return result;
    info.uid=credentials.uid[XSIM_EFFECTIVE_ID];info.real_uid=credentials.uid[XSIM_REAL_ID];info.saved_uid=credentials.uid[XSIM_SAVED_ID];
    info.gid=credentials.gid[XSIM_EFFECTIVE_ID];info.real_gid=credentials.gid[XSIM_REAL_ID];info.saved_gid=credentials.gid[XSIM_SAVED_ID];
    if(process->is64Bit())info.flags|=0x4;
    if(!(first.flags&0x40))info.flags|=0x4000;
    if(credentials.changed)info.flags|=0x100;
    if(first.command_len)std::memcpy(info.command,first.command,first.command_len);
    bool verifiedAlive = false;
    if (auto pidfd = process->cachedLinuxPidFd()) {
        struct pollfd pfd{pidfd->fd(), POLLIN, 0};
        int prc;
        do { prc = ::poll(&pfd, 1, 0); } while (prc < 0 && errno == EINTR);
        if (prc == 0 && !pfd.revents) {
            verifiedAlive = true;
        } else {
            return -3;
        }
    }
    if (!verifiedAlive) {
        if(!read_stat_once_fd(stat_guard.fd,last)||first.start!=last.start||first.parent!=last.parent||first.pid!=last.pid)return -3;
    }
    if(process->isDead())return -3;
    if(!caller->writeMemory(address,&info,sizeof(info)))return -14;
    return sizeof(info);
}
extern "C" int xsim_registered_short_bsd_info(void* context,int32_t pid,uint64_t address,int32_t size)
{
    try {return short_bsd_info(context,pid,address,size);}
    catch(const std::bad_alloc&) {return -12;}
    catch(...) {return -45;}
}

/* Only tasks without a registered Darwin parent enter through Linux identity.
 * Fork/exec continue to inherit their parent's separate Darwin state. Linux
 * supplementary groups are not a Darwin group list; it stays unknown. */
int xsim_linux_initial_credentials(pid_t pid,struct xsim_credentials* out)
{
    if(pid<=0||!out)return -22;
    char path[64];
    std::snprintf(path,sizeof(path),"/proc/%ld/status",static_cast<long>(pid));
    int fd=::open(path,O_RDONLY|O_CLOEXEC);
    if(fd<0)return -3;
    char stack_buf[4096];
    std::string overflow;
    const char* data=nullptr;
    size_t len=0;
    bool ok=read_proc_fd(fd,stack_buf,sizeof(stack_buf),overflow,65536,data,len);
    ::close(fd);
    if(!ok)return -3;
    struct xsim_credentials actual{};
    bool uid=false,gid=false;
    const char* cur=data;
    const char* end=data+len;
    while(cur<end) {
        const char* nl=static_cast<const char*>(std::memchr(cur,'\n',static_cast<size_t>(end-cur)));
        const char* line_end=nl?nl:end;
        const char* p=cur;
        while(p<line_end&&is_ascii_space(*p))++p;
        size_t rem=static_cast<size_t>(line_end-p);
        bool is_uid=(rem>=4&&std::memcmp(p,"Uid:",4)==0&&(rem==4||is_ascii_space(p[4])));
        bool is_gid=(!is_uid&&rem>=4&&std::memcmp(p,"Gid:",4)==0&&(rem==4||is_ascii_space(p[4])));
        if(is_uid||is_gid) {
            uint32_t* target=is_uid?actual.uid:actual.gid;
            const char* q=p+4;
            for(int k=0;k<3;++k) {
                while(q<line_end&&is_ascii_space(*q))++q;
                const char* tok=q;
                while(q<line_end&&!is_ascii_space(*q))++q;
                if(!parse_u32_token(tok,static_cast<size_t>(q-tok),target[k]))return -5;
            }
            if(is_uid)uid=true;else gid=true;
            if(uid&&gid)break;
        }
        cur=nl?nl+1:end;
    }
    if(!uid||!gid)return -5;
    actual.group_origin=XSIM_GROUPS_UNKNOWN_AT_ENTRY;actual.gmuid=XSIM_KAUTH_UID_NONE;
    *out=actual;return 0;
}

/* XNU proc_info.c:2141-2161,2198-2212,2515-2522: no same-UID gate. */
extern "C" int xsim_registered_platform_info(void* context,int32_t pid,uint64_t address,int32_t size) {
    try {
        if(size<4)return -12;
        auto caller=static_cast<DarlingServer::Process*>(context);
        if(!caller || caller->isDead() || pid<=0)return -3;
        auto found=DarlingServer::processRegistry().lookupEntryByNSID(pid);
        if(!found)return -3;
        uint32_t value=0;
        int error=(*found)->platformInfo(value);
        if(error)return error;
        return caller->writeMemory(address,&value,sizeof(value)) ? 4 : -14;
    } catch(const std::bad_alloc&) {return -12;}
    catch(...) {return -45;}
}
