/* Registry IDs identify actual processes for this server's lifetime. A
 * Process survives SETEXEC; a newly registered fork gets a distinct ID. */
#include <darlingserver/process.hpp>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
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
    std::ifstream maps("/proc/"+std::to_string(process->id())+"/maps");
    if(!maps)return -45;
    uint64_t selected=0;unsigned count=0;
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
