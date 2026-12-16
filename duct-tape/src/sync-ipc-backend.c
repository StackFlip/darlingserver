/* Bound-servicer sync IPC attachment. XNU xnu-12377.1.9 ipc_pset.c:611-668.
 * A real knote owns the actual reply port and a real workloop turnstile.
 * Unsupported ownership or a required scheduler promotion remains ENOTSUP.
 * XNU attaches without consulting a thread; an unowned, unbound workloop's
 * turnstile has no inheritor (kern_event.c:2036-2054) until a servicer binds
 * (kqueue_threadreq_bind, kern_event.c:5611,5662-5668). ATTACH with
 * servicer 0 records that state; BIND later makes the servicer inheritor.
 * v65: BIND reports which check refused, and DONATION reads the linked
 * donors' actual Linux priority so the next servicer can take XNU's pushed
 * priority before binding (pthread_workqueue.c:3312-3318,4331-4336). Neither
 * changes an answer or any scheduler state.
 * v67: XNU attaches a special reply already linked to another workloop
 * knote and relinks it to the new one (ipc_pset.c:643-658; ipc_port.c:
 * 2085-2089,2106-2107,2129-2133,2150-2155). The old knote keeps its own port
 * reference (ipc_pset.c:419-422); its detach neuters the linkage only while
 * the port still names that knote (ipc_pset.c:507-513,543-548).
 * Like XNU filt_wlattach_sync_ipc, accept PORT_SYNC_LINK_PORT after a
 * sync receive links the reply to its destination. The XNU helper
 * ipc_port_adjust_special_reply_port_locked redirects the receive turnstile
 * to the workloop, then drops the destination send turnstile and port
 * references after unlocking. STASH and RCV_THREAD remain unsupported.
 */
#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/thread.h>
#include <kern/ipc_tt.h>
#include <kern/turnstile.h>
#include <ipc/ipc_entry.h>
#include <ipc/ipc_object.h>
#include <ipc/ipc_port.h>
#include <ipc/ipc_right.h>
#include <ipc/ipc_space.h>
#include <sys/eventvar.h>
#include <sys/systm.h>
#include <stdlib.h>

enum { ATTACH=1, REMOVE=2, BIND=3, UNBIND=4, DESTROY=5, INSPECT=6, SETPRIORITY=7, DONATION=8, UPDATE_INHERITOR=9 };
/* Layout and check codes of native/workloop_sync_ipc_refusal.h. */
enum { BIND_OWNER=1, BIND_LOOP_TURNSTILE=2, BIND_NOTE_TURNSTILE=4, BIND_TARGET=7 };
struct bind_detail {int check;unsigned int name;int donor_tid,donor_priority,servicer_tid,servicer_priority,ts_priority,base_pri;};
_Static_assert(sizeof(struct bind_detail)==32,"client layout");
struct sync_note {struct knote kn;struct sync_note *next;};
struct dtape_sync_loop {
    struct kqworkloop queue;
    struct sync_note *notes;
    struct dtape_sync_loop *next;
};
extern int dtape_sync_ipc_linux_policy(void *,void *);
extern int dtape_sync_ipc_linux_check(void *,void *,int [4]);
extern int dtape_sync_ipc_linux_priority(void *,int *,int *);
static dtape_mutex_t admission_lock;
static unsigned int bound_loops;

void dtape_sync_ipc_init(void){dtape_mutex_init(&admission_lock);}

/* The caller retains target across admission. Death cleanup takes the same
 * admission lock; persistent TH_TERMINATE prevents a completed cleanup from
 * being followed by a new binding to that dead thread. */
static int target_live(thread_t target,dtape_task_t *task)
{
    if(!target || target->task!=&task->xnu_task)return 45;
    thread_lock(target);
    bool live=target->active && !(target->state&TH_TERMINATE);
    thread_unlock(target);
    return live?0:45;
}

static bool attachable_link(ipc_port_t port)
{
    return port->ip_sync_link_state==PORT_SYNC_LINK_NO_LINKAGE ||
        port->ip_sync_link_state==PORT_SYNC_LINK_PORT ||
        port->ip_sync_link_state==PORT_SYNC_LINK_WORKLOOP_KNOTE;
}

static void bind_thread(struct dtape_sync_loop *loop,thread_t thread)
{
    struct kqworkloop *queue=&loop->queue;
    if(queue->kqwl_owner==thread)return;
    if(loop->notes) {
        if(queue->kqwl_owner && !thread){assert(bound_loops);--bound_loops;}
        if(!queue->kqwl_owner && thread)++bound_loops;
    }
    if(thread)thread_reference(thread);
    thread_t old=queue->kqwl_owner;
    queue->kqwl_owner=thread;
    turnstile_update_inheritor(queue->kqwl_turnstile,thread,
        TURNSTILE_IMMEDIATE_UPDATE | (thread?TURNSTILE_INHERITOR_THREAD:0));
    turnstile_update_inheritor_complete(queue->kqwl_turnstile,TURNSTILE_INTERLOCK_NOT_HELD);
    if(old)thread_deallocate(old);
}

static void release_loop(struct dtape_sync_loop *loop)
{
    if(loop->notes && loop->queue.kqwl_owner){assert(bound_loops);--bound_loops;}
    while(loop->notes) {
        struct sync_note *note=loop->notes;loop->notes=note->next;
        filt_wldetach_sync_ipc(&note->kn);free(note);
    }
    bind_thread(loop,THREAD_NULL);
    struct turnstile *released=TURNSTILE_NULL;
    turnstile_complete((uintptr_t)&loop->queue,&loop->queue.kqwl_turnstile,
        &released,TURNSTILE_WORKLOOPS);
    turnstile_cleanup();
    turnstile_deallocate(released);
    free(loop);
}

void dtape_sync_ipc_task_dying(dtape_task_t *task)
{
    dtape_mutex_lock(&admission_lock);
    while(task->sync_ipc_loops) {
        struct dtape_sync_loop *loop=task->sync_ipc_loops;
        task->sync_ipc_loops=loop->next;release_loop(loop);
    }
    dtape_mutex_unlock(&admission_lock);
}

void dtape_sync_ipc_thread_dying(dtape_thread_t *thread)
{
    dtape_task_t *task=dtape_task_for_thread(thread);
    dtape_mutex_lock(&admission_lock);
    for(struct dtape_sync_loop *loop=task->sync_ipc_loops;loop;loop=loop->next)
        if(loop->queue.kqwl_owner==&thread->xnu_thread)bind_thread(loop,THREAD_NULL);
    dtape_mutex_unlock(&admission_lock);
}

/* Runs as an actual XNU trap, so current_space/current_thread and all kernel
 * locks use the authenticated calling task/thread rather than a server worker.
 * Output is diagnostic only: loop count, note count, inheritor thread id.
 */
int dtape_workloop_sync_ipc_backend(uint32_t op,uint64_t id,uint32_t name,
    uint32_t servicer,uint64_t output)
{
    dtape_task_t *task=dtape_task_for_xnu_task(current_task());
    thread_t current=current_thread();
    if(!task || !current || (!id && op!=SETPRIORITY))return 22;
    dtape_mutex_lock(&admission_lock);
    int error=0;thread_t supplied=THREAD_NULL;
    if(!task->xnu_task.active){error=3;goto out;}
    if(op==SETPRIORITY) {
        /* BSD setpriority selects a process, not a Linux TID. There is no
         * faithful process-policy backend here. Always reject it unchanged,
         * including before and after an attachment, rather than bypass the
         * lifetime invariant through a thread-only Linux mutation. */
        error=45;
        goto out;
    }
    struct dtape_sync_loop **slot=&task->sync_ipc_loops;
    unsigned int loops=0;
    while(*slot && (*slot)->queue.kqwl_dynamicid!=id){slot=&(*slot)->next;++loops;}
    struct dtape_sync_loop *loop=*slot;
    if(op==INSPECT) {
        uint64_t result[4]={0,0,0,bound_loops};
        for(struct dtape_sync_loop *p=task->sync_ipc_loops;p;p=p->next)++result[0];
        if(loop) {
            for(struct sync_note *p=loop->notes;p;p=p->next)++result[1];
            if(loop->queue.kqwl_owner)result[2]=thread_tid(loop->queue.kqwl_owner);
        }
        error=copyout(result,output,sizeof(result));goto out;
    }
    if(op==DONATION) {
        /* Read-only: linked donors of this task's loop and their actual
         * Linux priority. No loop, or no linked donor, reports count 0. */
        struct bind_detail detail={0,0,-1,-1,-1,-1,-1,(int)current->base_pri};
        if(loop) {
            detail.ts_priority=loop->queue.kqwl_turnstile->ts_priority;
            for(struct sync_note *note=loop->notes;note;note=note->next) {
                ipc_port_t port=ip_from_mq(note->kn.kn_mqueue);ip_lock(port);
                thread_t donor=port->ip_sync_link_state==PORT_SYNC_LINK_WORKLOOP_KNOTE &&
                    port->ip_sync_inheritor_knote==&note->kn?port->ip_messages.imq_srp_owner_thread:THREAD_NULL;
                int tid=-1,priority=-1;
                if(donor && !dtape_sync_ipc_linux_priority(dtape_thread_for_xnu_thread(donor)->context,&tid,&priority)) {
                    ++detail.check;
                    if(priority>detail.donor_priority) {
                        detail.name=(unsigned int)note->kn.kn_id;detail.donor_tid=tid;detail.donor_priority=priority;
                    }
                }
                ip_unlock(port);
            }
        }
        dtape_sync_ipc_linux_priority(dtape_thread_for_xnu_thread(current)->context,
            &detail.servicer_tid,&detail.servicer_priority);
        error=copyout(&detail,output,sizeof(detail));goto out;
    }
    if(op==DESTROY) {
        if(loop){*slot=loop->next;release_loop(loop);}goto out;
    }
    if(op==UNBIND) {
        if(loop) {
            if(loop->queue.kqwl_owner && loop->queue.kqwl_owner!=current){error=45;goto out;}
            bind_thread(loop,THREAD_NULL);
            if(!loop->notes){*slot=loop->next;release_loop(loop);}
        }
        goto out;
    }
    if(op==REMOVE) {
        if(!loop){error=2;goto out;}
        struct sync_note **note=&loop->notes;
        while(*note && (*note)->kn.kn_id!=name)note=&(*note)->next;
        if(!*note){error=2;goto out;}
        struct sync_note *old=*note;*note=old->next;
        if(!loop->notes && loop->queue.kqwl_owner){assert(bound_loops);--bound_loops;}
        filt_wldetach_sync_ipc(&old->kn);free(old);
        if(!loop->notes && !loop->queue.kqwl_owner){*slot=loop->next;release_loop(loop);}
        goto out;
    }
    if(op==UPDATE_INHERITOR) {
        if(loop) {
            if(!servicer) {
                bind_thread(loop,THREAD_NULL);
                if(!loop->notes){*slot=loop->next;release_loop(loop);}
            } else {
                supplied=port_name_to_thread(servicer,PORT_TO_THREAD_NONE);
                if(target_live(supplied,task)){error=45;goto out;}
                int values[4]={-1,-1,-1,-1};
                if(loop->queue.kqwl_turnstile->ts_priority>supplied->base_pri ||
                   dtape_sync_ipc_linux_check(dtape_thread_for_xnu_thread(supplied)->context,NULL,values)) {
                    error=45;goto out;
                }
                for(struct sync_note *note=loop->notes;note;note=note->next) {
                    ipc_port_t port=ip_from_mq(note->kn.kn_mqueue);ip_lock(port);
                    if(port->ip_sync_link_state==PORT_SYNC_LINK_WORKLOOP_KNOTE &&
                       port->ip_sync_inheritor_knote==&note->kn) {
                        thread_t donor=port->ip_messages.imq_srp_owner_thread;
                        struct turnstile *donation=*port_rcv_turnstile_address(port);
                        if((donation && donation->ts_priority>supplied->base_pri) ||
                           dtape_sync_ipc_linux_check(dtape_thread_for_xnu_thread(supplied)->context,
                               donor?dtape_thread_for_xnu_thread(donor)->context:NULL,values)) {
                            error=45;
                        }
                    }
                    ip_unlock(port);if(error)goto out;
                }
                bind_thread(loop,supplied);
            }
        }
        goto out;
    }
    if(op!=ATTACH && op!=BIND){error=45;goto out;}
    /* Unbound attach: no inheritor, so no donation is applied to any thread
     * and no Linux priority check applies until BIND revalidates it. */
    bool unbound=op==ATTACH && !servicer;
    /* BIND's answer is unchanged from v64; detail only names the check. */
    struct bind_detail detail={0,0,-1,-1,-1,-1,-1,(int)current->base_pri};
    if(!unbound) {
        supplied=port_name_to_thread(servicer,PORT_TO_THREAD_NONE);
        if(target_live(supplied,task) || (op==BIND && supplied!=current)){
            error=45;detail.check=BIND_TARGET;goto bind_out;
        }
    }
    if(op==BIND) {
        if(loop) {
            detail.ts_priority=loop->queue.kqwl_turnstile->ts_priority;
            if(loop->queue.kqwl_owner && loop->queue.kqwl_owner!=current){
                error=45;detail.check=BIND_OWNER;goto bind_out;
            }
            int values[4]={-1,-1,-1,-1};
            if(loop->queue.kqwl_turnstile->ts_priority>current->base_pri)detail.check=BIND_LOOP_TURNSTILE;
            else detail.check=dtape_sync_ipc_linux_check(dtape_thread_for_xnu_thread(current)->context,NULL,values);
            detail.servicer_tid=values[0];detail.servicer_priority=values[1];
            if(detail.check){error=45;goto bind_out;}
            for(struct sync_note *note=loop->notes;note;note=note->next) {
                ipc_port_t port=ip_from_mq(note->kn.kn_mqueue);ip_lock(port);
                if(port->ip_sync_link_state==PORT_SYNC_LINK_WORKLOOP_KNOTE &&
                   port->ip_sync_inheritor_knote==&note->kn) {
                    thread_t donor=port->ip_messages.imq_srp_owner_thread;
                    struct turnstile *donation=*port_rcv_turnstile_address(port);
                    int check=0;
                    if(donation && donation->ts_priority>current->base_pri) {
                        check=BIND_NOTE_TURNSTILE;detail.ts_priority=donation->ts_priority;
                    } else {
                        check=dtape_sync_ipc_linux_check(dtape_thread_for_xnu_thread(current)->context,
                            donor?dtape_thread_for_xnu_thread(donor)->context:NULL,values);
                        detail.servicer_tid=values[0];detail.servicer_priority=values[1];
                        detail.donor_tid=values[2];detail.donor_priority=values[3];
                    }
                    if(check){error=45;detail.check=check;detail.name=(unsigned int)note->kn.kn_id;}
                }
                ip_unlock(port);if(error)goto bind_out;
            }
            bind_thread(loop,current);
        }
bind_out:
        /* A failed diagnostic copyout never replaces the BIND answer. */
        if(op==BIND && output)(void)copyout(&detail,output,sizeof(detail));
        goto out;
    }
    /* Validate and retain the precise measured special-reply right before
     * any allocation or linkage mutation. Other eligible shapes remain 45.
     */
    ipc_space_t space=current_space();ipc_entry_t entry;
    if(ipc_right_lookup_read(space,name,&entry)!=KERN_SUCCESS){error=2;goto out;}
    ipc_entry_bits_t bits=entry->ie_bits & MACH_PORT_TYPE_ALL_RIGHTS;
    if(!(bits&(MACH_PORT_TYPE_RECEIVE|MACH_PORT_TYPE_SEND|MACH_PORT_TYPE_SEND_ONCE))){
        is_read_unlock(space);error=2;goto out;
    }
    ipc_port_t port=ip_object_to_port(entry->ie_object);ip_lock(port);is_read_unlock(space);
    if(!ip_active(port) || !(bits&MACH_PORT_TYPE_SEND_ONCE) || !port->ip_specialreply){
        error=2;ip_unlock(port);goto out;
    }
    if(port->ip_sync_link_state==PORT_SYNC_LINK_ANY){error=2;ip_unlock(port);goto out;}
    if(!attachable_link(port)){error=45;ip_unlock(port);goto out;}
    thread_t donor=port->ip_messages.imq_srp_owner_thread;
    struct turnstile *donation=*port_rcv_turnstile_address(port);
    if(!unbound && ((donation && donation->ts_priority>supplied->base_pri) ||
       dtape_sync_ipc_linux_policy(dtape_thread_for_xnu_thread(supplied)->context,
           donor?dtape_thread_for_xnu_thread(donor)->context:NULL))) {
        error=45;ip_unlock(port);goto out;
    }
    ip_reference(port);ip_unlock(port);
    if(loop && loop->queue.kqwl_owner && loop->queue.kqwl_owner!=supplied){
        error=45;ip_release(port);goto out;
    }
    unsigned int notes=0;
    if(loop)for(struct sync_note *p=loop->notes;p;p=p->next) {
        if(p->kn.kn_id==name){error=17;ip_release(port);goto out;}++notes;
    }
    if(loops>=4096 || notes>=4096){error=12;ip_release(port);goto out;}
    struct sync_note *note=malloc(sizeof(*note));
    if(!note){error=12;ip_release(port);goto out;}
    memset(note,0,sizeof(*note));
    bool created=false;
    if(!loop) {
        loop=malloc(sizeof(*loop));
        if(!loop){free(note);ip_release(port);error=12;goto out;}
        memset(loop,0,sizeof(*loop));
        loop->queue.kqwl_state=KQ_WORKLOOP;
        loop->queue.kqwl_dynamicid=id;
        struct turnstile *ts=turnstile_alloc();
        turnstile_prepare((uintptr_t)&loop->queue,&loop->queue.kqwl_turnstile,ts,TURNSTILE_WORKLOOPS);
        created=true;
    }
    thread_t previous_owner=loop->queue.kqwl_owner;
    bind_thread(loop,supplied);
    note->kn.kn_filter=EVFILT_WORKLOOP;note->kn.kn_id=name;
    note->kn.kn_flags=EV_DISABLE;note->kn.kn_sfflags=NOTE_WL_SYNC_IPC;
    note->kn.kn_kq_packed=VM_PACK_POINTER((uintptr_t)&loop->queue,KNOTE_KQ_PACKED);
    /* Revalidate the same actual name/object under both locks after allocation.
     * A sender can finish or reuse its reply port while allocation runs. */
    if(!unbound && target_live(supplied,task))error=45;
    else if(ipc_right_lookup_read(space,name,&entry)!=KERN_SUCCESS)error=2;
    else {
        if(!(entry->ie_bits&MACH_PORT_TYPE_SEND_ONCE) || ip_object_to_port(entry->ie_object)!=port) {
            is_read_unlock(space);error=2;
        } else {
            ip_lock(port);is_read_unlock(space);
            donor=port->ip_messages.imq_srp_owner_thread;
            donation=*port_rcv_turnstile_address(port);
            if(!ip_active(port) || !port->ip_specialreply || port->ip_sync_link_state==PORT_SYNC_LINK_ANY)error=2;
            else if(!attachable_link(port) || (!unbound &&
                ((donation && donation->ts_priority>supplied->base_pri) ||
                dtape_sync_ipc_linux_policy(dtape_thread_for_xnu_thread(supplied)->context,
                    donor?dtape_thread_for_xnu_thread(donor)->context:NULL))))error=45;
            if(error)ip_unlock(port);
            else {
                ipc_port_adjust_special_reply_port_locked(port,&note->kn,
                    IPC_PORT_ADJUST_SR_LINK_WORKLOOP,FALSE);
                assert(note->kn.kn_mqueue==&port->ip_messages);
            }
        }
    }
    ip_release(port);
    if(error) {
        free(note);
        if(created)release_loop(loop);else bind_thread(loop,previous_owner);
        goto out;
    }
    if(!loop->notes && loop->queue.kqwl_owner)++bound_loops;
    note->next=loop->notes;loop->notes=note;
    if(created){loop->next=task->sync_ipc_loops;task->sync_ipc_loops=loop;}
out:
    dtape_mutex_unlock(&admission_lock);
    if(supplied)thread_deallocate(supplied);
    return error;
}
