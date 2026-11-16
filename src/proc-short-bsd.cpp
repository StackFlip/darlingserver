/* Resolve the actual registered target before reading Linux procfs. Namespace
 * IDs, stable starttime and all live threads prevent confusing a loader leader
 * with either another namespace's process or a fully terminated process. */
#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/registry.hpp>
#include <darlingserver/duct-tape.h>
#include <xsim-credentials.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
namespace {
struct short_bsd {
    uint32_t pid,parent,group,status;
    char command[16];
    uint32_t flags,uid,gid,real_uid,real_gid,saved_uid,saved_gid,reserved;
};
static_assert(sizeof(short_bsd)==64,"published short-BSD process ABI");
struct linux_stat {
    uint32_t pid,parent,flags;uint64_t start;
    char state;std::string command;
};
bool read_stat(const std::string& path,linux_stat& result)
{
    std::ifstream stream(path);if(!stream)return false;
    std::string text((std::istreambuf_iterator<char>(stream)),std::istreambuf_iterator<char>());
    if(text.size()>16384)return false;
    auto begin=text.find('('),end=text.rfind(')');
    if(begin==std::string::npos||end==std::string::npos||end<=begin)return false;
    std::istringstream pid(text.substr(0,begin));
    if(!(pid>>result.pid))return false;
    result.command=text.substr(begin+1,end-begin-1);
    std::istringstream fields(text.substr(end+1));std::vector<std::string> words;std::string word;
    while(fields>>word)words.push_back(word);
    if(words.size()<20||words[0].size()!=1)return false;
    result.state=words[0][0];
    try {
        result.parent=std::stoul(words[1]);result.flags=std::stoul(words[6]);result.start=std::stoull(words[19]);
    } catch(...) {return false;}
    return result.start!=0;
}
bool namespace_ids(uint32_t pid,std::vector<uint32_t>& ids,std::vector<uint32_t>& groups)
{
    std::ifstream stream("/proc/"+std::to_string(pid)+"/status");if(!stream)return false;
    std::string line;
    while(std::getline(stream,line)) {
        std::istringstream fields(line);std::string key;fields>>key;
        if(key!="NSpid:"&&key!="NSpgid:")continue;
        auto& values=key=="NSpid:"?ids:groups;uint32_t value;
        while(fields>>value)values.push_back(value);
    }
    return !ids.empty()&&ids.front()==pid&&groups.size()==ids.size();
}
int process_status(uint32_t pid,uint32_t& status)
{
    std::error_code error;std::filesystem::directory_iterator threads("/proc/"+std::to_string(pid)+"/task",error);
    if(error)return -3;
    unsigned running=0,sleeping=0,stopped=0,dead=0;
    const auto end=std::filesystem::directory_iterator();
    for(;threads!=end;threads.increment(error)) {
        if(error)return -3;
        const auto& thread=*threads;
        linux_stat state{};if(!read_stat((thread.path()/"stat").string(),state))continue;
        switch(state.state) {
        case 'R':++running;break;
        case 'S':case 'D':case 'I':++sleeping;break;
        case 'T':case 't':++stopped;break;
        case 'Z':case 'X':case 'x':++dead;break;
        default:return -45;
        }
    }
    if(error)return -3;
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
    std::ifstream children("/proc/"+std::to_string(_pid)+"/task/"+
                           std::to_string(actualCreator->id())+"/children");
    if(!children)return -45;
    pid_t actualChild=0;bool isChild=false;
    while(children>>actualChild)if(actualChild==child->_pid){isChild=true;break;}
    if(!isChild)return -1;
    linux_stat before{},after{};
    std::string path="/proc/"+std::to_string(child->_pid)+"/stat";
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
    std::string root="/proc/"+std::to_string(process->id());
    linux_stat first{},last{};
    if(!read_stat(root+"/stat",first)||first.pid!=static_cast<uint32_t>(process->id()))return -3;
    std::vector<uint32_t> ids,groups;
    if(!namespace_ids(first.pid,ids,groups)||ids.back()!=static_cast<uint32_t>(pid))return -45;
    short_bsd info{};info.pid=pid;info.group=groups.back();
    if(first.parent) {
        std::vector<uint32_t> parents,parent_groups;
        if(!namespace_ids(first.parent,parents,parent_groups))return -45;
        if(parents.size()==ids.size())info.parent=parents.back();
        else if(parents.size()>ids.size())return -45;
    }
    int result=process_status(first.pid,info.status);if(result)return result;
    struct xsim_credentials credentials{};
    result=process->credentialSnapshot(&credentials);if(result)return result;
    info.uid=credentials.uid[XSIM_EFFECTIVE_ID];info.real_uid=credentials.uid[XSIM_REAL_ID];info.saved_uid=credentials.uid[XSIM_SAVED_ID];
    info.gid=credentials.gid[XSIM_EFFECTIVE_ID];info.real_gid=credentials.gid[XSIM_REAL_ID];info.saved_gid=credentials.gid[XSIM_SAVED_ID];
    if(process->is64Bit())info.flags|=0x4;
    if(!(first.flags&0x40))info.flags|=0x4000;
    if(credentials.changed)info.flags|=0x100;
    std::memcpy(info.command,first.command.data(),std::min(first.command.size(),sizeof(info.command)));
    if(!read_stat(root+"/stat",last)||first.start!=last.start||first.parent!=last.parent||first.pid!=last.pid||process->isDead())return -3;
    if(!caller->writeMemory(address,&info,sizeof(info)))return -14;
    return sizeof(info);
}
extern "C" int xsim_registered_short_bsd_info(void* context,int32_t pid,uint64_t address,int32_t size)
{
    try {return short_bsd_info(context,pid,address,size);}
    catch(const std::bad_alloc&) {return -12;}
    catch(const std::filesystem::filesystem_error&) {return -3;}
    catch(...) {return -45;}
}

/* Only tasks without a registered Darwin parent enter through Linux identity.
 * Fork/exec continue to inherit their parent's separate Darwin state. Linux
 * supplementary groups are not a Darwin group list; it stays unknown. */
int xsim_linux_initial_credentials(pid_t pid,struct xsim_credentials* out)
{
    if(pid<=0||!out)return -22;
    std::ifstream stream("/proc/"+std::to_string(pid)+"/status");
    if(!stream)return -3;
    struct xsim_credentials actual{};
    bool uid=false,gid=false;std::string line;
    while(std::getline(stream,line)) {
        std::istringstream fields(line);std::string key;fields>>key;
        if(key!="Uid:"&&key!="Gid:")continue;
        auto ids=key=="Uid:"?actual.uid:actual.gid;
        if(!(fields>>ids[0]>>ids[1]>>ids[2]))return -5;
        if(key=="Uid:")uid=true;else gid=true;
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
