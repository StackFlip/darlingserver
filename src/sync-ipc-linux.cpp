/* The measured operation needs no priority change when the actual normal
 * worker already has at least its waiting donor's priority. The caller holds
 * the backend admission mutex through this check and attachment publication.
 * Guest BSD priority mutations remain unsupported, while internal callback
 * scheduler changes precede BIND or follow UNBIND.
 * v65: the same checks also report which one refused and the actual Linux
 * values read, so a refused BIND names its cause. Answers are unchanged.
 */
#include <darlingserver/thread.hpp>
#include <sched.h>
#include <sys/resource.h>
#include <cerrno>

/* Linux raw priority 20-nice of a live SCHED_OTHER thread, or nonzero. */
extern "C" int dtape_sync_ipc_linux_priority(void *context,int *tid,int *priority)
{
    auto thread=static_cast<DarlingServer::Thread *>(context);
    if(!thread || thread->isDead() || thread->id()<=0)return 45;
    *tid=thread->id();
    if(sched_getscheduler(thread->id())!=SCHED_OTHER)return 45;
    errno=0;
    int nice=getpriority(PRIO_PROCESS,thread->id());
    if(errno)return 45;
    *priority=20-nice;
    return 0;
}

/* 0, 3 servicer policy, 5 donor policy or 6 donor nice below the servicer's
 * (the check codes of native/workloop_sync_ipc_refusal.h). */
extern "C" int dtape_sync_ipc_linux_check(void *owner_context,void *donor_context,int values[4])
{
    if(dtape_sync_ipc_linux_priority(owner_context,&values[0],&values[1]))return 3;
    if(!donor_context)return 0;
    if(dtape_sync_ipc_linux_priority(donor_context,&values[2],&values[3]))return 5;
    return values[3]>values[1] ? 6 : 0;
}

extern "C" int dtape_sync_ipc_linux_policy(void *owner_context,void *donor_context)
{
    int values[4]={-1,-1,-1,-1};
    return dtape_sync_ipc_linux_check(owner_context,donor_context,values)?45:0;
}
