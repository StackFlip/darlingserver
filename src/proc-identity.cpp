/* Registry IDs identify actual processes for this server's lifetime. A
 * Process survives SETEXEC; a newly registered fork gets a distinct ID. */
#include <darlingserver/process.hpp>
#include "../xsim/procmap_query.hpp"
#include <cstdint>
#include <cstdio>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <string>
#include <unistd.h>
extern "C" int xsim_registered_process_ids(void *context, int32_t pid,
    uint64_t *unique, uint64_t *parent)
{
    auto process=static_cast<DarlingServer::Process *>(context);
    if(!process || process->nsid()!=pid)return -3;
    *unique=process->eternalID();
    if(auto owner=process->parentProcess())*parent=owner->eternalID();
    else *parent=0;
    return *unique ? 0:-3;
}

/* Darling's registered host-dyld list can omit the simulator main image.
 * Read the actual calling Process's file-backed VM mappings instead. A
 * unique live MH_EXECUTE header is required; unavailable/ambiguous metadata
 * is ENOTSUP. No on-disk UUID or caller-supplied image address is trusted. */
extern "C" int xsim_registered_executable_header(void *context,int32_t pid,
    uint64_t *address)
{
    auto process=static_cast<DarlingServer::Process *>(context);
    if(!process||process->nsid()!=pid||process->isDead())return -3;
    const std::string mapsPath="/proc/"+std::to_string(process->id())+"/maps";
    uint64_t selected=0;unsigned count=0;
    int mapsFd=::open(mapsPath.c_str(),O_RDONLY|O_CLOEXEC);
    if(mapsFd<0)return -45;
    bool useFallback=false;
    uint64_t addr=0;
    for(;;) {
        Xsim::xsim_procmap_query res{};
        auto q=Xsim::procmapQueryFd(mapsFd,addr,
            Xsim::kProcmapQueryCoveringOrNextVma|Xsim::kProcmapQueryVmaReadable|Xsim::kProcmapQueryFileBackedVma,res);
        if(q==Xsim::ProcmapQueryResult::NotFound)break;
        if(q==Xsim::ProcmapQueryResult::Unsupported){useFallback=true;break;}
        if(++count>32768){::close(mapsFd);return -45;}
        if(res.inode&&res.vma_end>res.vma_start&&res.vma_end-res.vma_start>=32) {
            struct {uint32_t magic,cpu,subtype,type,count,bytes,flags,reserved;} header{};
            if(!process->readMemory(res.vma_start,&header,sizeof(header))){::close(mapsFd);return -45;}
            if(header.magic==0xfeedfacf&&header.cpu==0x1000007&&header.type==2) {
                if(selected&&selected!=res.vma_start){::close(mapsFd);return -45;}
                selected=res.vma_start;
            }
        }
        if(res.vma_end==UINT64_MAX||res.vma_end<=addr)break;
        addr=res.vma_end;
    }
    ::close(mapsFd);
    if(!useFallback) {
        if(!selected||process->isDead())return -45;
        *address=selected;
        return 0;
    }
    selected=0;count=0;
    std::ifstream maps(mapsPath);
    if(!maps)return -45;
    std::string line;
    while(std::getline(maps,line)){
        if(++count>32768)return -45;
        std::istringstream fields(line);
        std::string range,permissions,offset,device;uint64_t inode=0;
        if(!(fields>>range>>permissions>>offset>>device>>inode))return -45;
        if(!inode||permissions.empty()||permissions[0]!='r')continue;
        unsigned long long start=0,end=0;
        if(std::sscanf(range.c_str(),"%llx-%llx",&start,&end)!=2||end<=start||end-start<32)return -45;
        struct {uint32_t magic,cpu,subtype,type,count,bytes,flags,reserved;} header{};
        if(!process->readMemory(start,&header,sizeof(header)))return -45;
        if(header.magic!=0xfeedfacf||header.cpu!=0x1000007||header.type!=2)continue;
        if(selected&&selected!=start)return -45;
        selected=start;
    }
    if(!maps.eof()||!selected||process->isDead())return -45;
    *address=selected;
    return 0;
}
