/* Return actual registered self-process identity and its real mapped main
 * executable UUID. Unavailable dyld metadata is an error, never a fake UUID. */
#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/hooks.internal.h>
#include <kern/task.h>
#include <stdint.h>
#include <stddef.h>
struct unique_info {
    uint8_t uuid[16];uint64_t unique,parent;int32_t version;
    uint32_t reserved2;uint64_t reserved3,reserved4;
};
_Static_assert(sizeof(struct unique_info)==56,"PROC_PIDUNIQIDENTIFIERINFO ABI");
extern int xsim_registered_process_ids(void *,int32_t,uint64_t *,uint64_t *);
extern int xsim_registered_executable_header(void *,int32_t,uint64_t *);
static int read_task(dtape_task_t *task,uint64_t address,void *out,size_t size)
{
    if(!address || address>UINT64_MAX-size)return 0;
    return dtape_hooks->task_read_memory(task->context,address,out,size);
}
static int executable_uuid(dtape_task_t *task,uint8_t uuid[16])
{
    /* The actual simulator main is absent from Darling's host dyld list;
     * forked tasks also begin with no registered dyld info. The live calling
     * Process's file-backed VM mappings are authoritative for both cases. */
    uint64_t main_header=0;
    int result=xsim_registered_executable_header(task->context,(int32_t)task->saved_pid,&main_header);
    if(result)return result;
    struct {uint32_t magic,cpu,subtype,type,count,bytes,flags,reserved;} header;
    if(!read_task(task,main_header,&header,sizeof(header))||header.magic!=0xfeedfacf||
       header.cpu!=0x1000007||header.type!=2||header.count>4096||header.bytes>1048576)return -45;
    uint64_t cursor=main_header+sizeof(header);uint32_t consumed=0;
    int has_uuid=0;
    for(uint32_t i=0;i<header.count;i++){
        struct {uint32_t kind,size;} command;
        if(header.bytes-consumed<sizeof(command)||!read_task(task,cursor,&command,sizeof(command))||
           command.size<8||command.size>header.bytes-consumed)return -45;
        if(command.kind==0x1b){
            if(has_uuid||command.size!=24||!read_task(task,cursor+8,uuid,16))return -45;
            has_uuid=1;
        }
        consumed+=command.size;cursor+=command.size;
    }
    return has_uuid?0:-45;
}
kern_return_t xsim_proc_unique_info(task_t calling_task,int32_t pid,
    uint64_t address,int32_t size,int32_t *result)
{
    if(calling_task==TASK_NULL||calling_task!=current_task())return KERN_INVALID_ARGUMENT;
    *result=-3;
    dtape_task_t *task=dtape_task_for_xnu_task(calling_task);
    if(size<56){*result=-12;return KERN_SUCCESS;}
    if(pid<=0||task->saved_pid!=(uint32_t)pid)return KERN_SUCCESS;
    struct unique_info info={0};
    task_lock(calling_task);
    int active=calling_task->active;
    info.version=(int32_t)calling_task->audit_token.val[7];
    task_unlock(calling_task);
    if(!active)return KERN_SUCCESS;
    *result=xsim_registered_process_ids(task->context,pid,&info.unique,&info.parent);
    if(*result)return KERN_SUCCESS;
    *result=executable_uuid(task,info.uuid);
    if(*result)return KERN_SUCCESS;
    if(!info.version){*result=-45;return KERN_SUCCESS;}
    if(!dtape_hooks->task_write_memory(task->context,address,&info,sizeof(info))){*result=-14;return KERN_SUCCESS;}
    *result=sizeof(info);return KERN_SUCCESS;
}
