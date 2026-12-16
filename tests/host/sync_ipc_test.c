/* Run the server backend and imported XNU functions in sync-ipc.inc.
 * Model only the resources they touch, with checked locks and references. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef bool boolean_t, dtape_mutex_t;

static void take_lock(bool *lock)
{
    assert(!*lock);
    *lock = true;
}

static void drop_lock(bool *lock)
{
    assert(*lock);
    *lock = false;
}

typedef uint32_t ipc_entry_bits_t, turnstile_update_flags_t;
typedef void *turnstile_inheritor_t;
typedef struct {
    struct { bool active; } xnu_task;
    struct dtape_sync_loop *sync_ipc_loops;
} dtape_task_t;
typedef struct thread {
    void *task, *context;
    int base_pri, state, refs;
    bool active;
} *thread_t;
typedef struct { struct thread xnu_thread; } dtape_thread_t;
struct turnstile {
    void *inheritor;
    int ts_priority, ts_port_ref, refs;
};
struct kqworkloop {
    int kqwl_state;
    uint64_t kqwl_dynamicid;
    thread_t kqwl_owner;
    struct turnstile *kqwl_turnstile;
};
typedef struct queue {
    thread_t imq_srp_owner_thread;
    struct knote *imq_inheritor_knote;
    bool locked;
} *ipc_mqueue_t;
struct knote {
    int kn_filter, kn_flags;
    uint32_t kn_sfflags, kn_id;
    uintptr_t kn_ext[4], kn_kq_packed;
    void *kn_hook;
    ipc_mqueue_t kn_mqueue;
};
typedef struct port {
    struct queue ip_messages;
    bool locked, ip_specialreply, ip_sync_bootstrap_checkin;
    int ip_sync_link_state, refs;
    union {
        struct port *ip_sync_inheritor_port;
        struct knote *ip_sync_inheritor_knote;
        struct turnstile *ip_sync_inheritor_ts;
    };
    struct turnstile *receive, *send;
} *ipc_port_t;
typedef struct entry { ipc_entry_bits_t ie_bits; ipc_port_t ie_object; } *ipc_entry_t;
typedef bool *ipc_space_t;

static dtape_task_t test_task = { .xnu_task.active = true };
static struct thread worker = { .task = &test_task.xnu_task, .active = true, .base_pri = 20 };
static struct thread client;
static struct port reply, dest;
static struct turnstile receive, send;
static bool space_locked;
static int lookups, revalidate_priority, completions;
static struct entry right = { 0x40000, &reply };

enum { KERN_SUCCESS = 0, FALSE = 0, TH_TERMINATE = 1, EVFILT_WORKLOOP = -17,
    EV_DISABLE = 8, NOTE_WL_SYNC_IPC = 0x80000000, KQ_WORKLOOP = 1,
    MACH_PORT_TYPE_RECEIVE = 0x20000, MACH_PORT_TYPE_SEND = 0x10000,
    MACH_PORT_TYPE_SEND_ONCE = 0x40000, MACH_PORT_TYPE_ALL_RIGHTS = 0x1f0000,
    TURNSTILE_IMMEDIATE_UPDATE = 1, TURNSTILE_INHERITOR_THREAD = 2,
    TURNSTILE_INHERITOR_TURNSTILE = 4, TURNSTILE_SYNC_IPC = 5, TURNSTILE_WORKLOOPS = 6 };

#define THREAD_NULL NULL
#define IPC_PORT_NULL NULL
#define TURNSTILE_NULL NULL
#define TURNSTILE_INHERITOR_NULL NULL
#define current_thread() (&worker)
#define current_space() (&space_locked)
#define dtape_task_for_xnu_task(t) (&test_task)
#define dtape_task_for_thread(t) (&test_task)
#define dtape_thread_for_xnu_thread(t) (t)
#define thread_tid(t) ((uintptr_t)(t))
#define thread_reference(t) (++(t)->refs)
#define thread_deallocate(t) assert(--(t)->refs >= 0)
#define thread_lock(t) ((void)(t))
#define thread_unlock(t) ((void)(t))
#define port_name_to_thread(name, flags) (thread_reference(&worker), &worker)
#define copyout(src, dst, size) (memcpy((void *)(dst), src, size), 0)
#define dtape_mutex_init(m) (*(m) = false)
#define dtape_mutex_lock(m) take_lock(m)
#define dtape_mutex_unlock(m) drop_lock(m)
#define is_read_unlock(s) dtape_mutex_unlock(s)
#define ip_lock(p) dtape_mutex_lock(&(p)->locked)
#define ip_lock_held(p) assert((p)->locked)
#define ip_unlock(p) do { assert(!(p)->ip_messages.locked); dtape_mutex_unlock(&(p)->locked); } while (0)
#define imq_held(q) assert((q)->locked)
#define imq_unlock(q) dtape_mutex_unlock(&(q)->locked)
#define ip_object_to_port(p) (p)
#define ip_from_mq(q) ((ipc_port_t)(q))
#define ip_active(p) ((p)->refs > 0)
#define ip_reference(p) (++(p)->refs)
#define port_send_turnstile(p) ((p)->send)
#define port_send_turnstile_address(p) (&(p)->send)
#define port_rcv_turnstile_address(p) (&(p)->receive)
#define ipc_port_rcv_turnstile(p) ((p)->receive)
#define ITH_KNOTE_VALID(kn, type) ((kn) != NULL)
#define VM_PACK_POINTER(ptr, type) (ptr)
#define filt_ipc_kqueue_turnstile(kn) (((struct kqworkloop *)(kn)->kn_kq_packed)->kqwl_turnstile)
#define filt_machport_kqueue_has_turnstile(kn) (abort(), false)
#define ipc_port_adjust_sync_link_state_locked(...) abort()
#define ipc_special_reply_port_msg_sent_reset(p) abort()
#define ipc_special_reply_port_lost_link(p) ((void)(p))
#define ipc_special_reply_stash_pid_locked(...) abort()
#define turnstile_alloc() calloc(1, sizeof(struct turnstile))
#define turnstile_prepare(key, slot, ts, type) (*(slot) = (ts))
#define turnstile_reference(ts) (++(ts)->refs)
#define turnstile_deallocate(ts) free(ts)
#define turnstile_deallocate_safe(ts) assert(--(ts)->refs >= 0)
#define turnstile_cleanup() assert(!dest.ip_messages.locked)
#define turnstile_update_inheritor_complete(ts, flags) assert(!reply.locked && !reply.ip_messages.locked)

static int ipc_right_lookup_read(ipc_space_t space, uint32_t name, ipc_entry_t *entry)
{
    assert(name == 123);
    dtape_mutex_lock(space);
    *entry = &right;
    if (++lookups == 2 && revalidate_priority)
        receive.ts_priority = revalidate_priority;
    return KERN_SUCCESS;
}

static void imq_lock(ipc_mqueue_t q)
{
    if (q == &dest.ip_messages) {
        assert(!space_locked && !reply.locked && !reply.ip_messages.locked);
        assert(receive.inheritor != &send && receive.refs == 1);
    } else {
        assert(q == &reply.ip_messages && reply.locked);
    }
    dtape_mutex_lock(&q->locked);
}

static void ip_release(ipc_port_t port)
{
    assert(!port->locked && !port->ip_messages.locked && --port->refs >= 1);
    if (port == &dest)
        assert(!reply.locked && !reply.ip_messages.locked &&
            (send.ts_port_ref ? dest.send == &send && send.refs == 1 && !completions :
                !dest.send && !send.refs && completions == 1));
}

static void turnstile_update_inheritor(struct turnstile *ts, void *target, unsigned flags)
{
    if (ts == &receive) {
        assert(reply.locked && reply.ip_messages.locked && !space_locked);
        assert(flags == (TURNSTILE_IMMEDIATE_UPDATE | TURNSTILE_INHERITOR_TURNSTILE));
    }
    ts->inheritor = target;
}

static void turnstile_complete(uintptr_t key, struct turnstile **slot,
    struct turnstile **out, int type)
{
    assert(out && *slot);
    if (type == TURNSTILE_SYNC_IPC) {
        assert(key == (uintptr_t)&dest && dest.ip_messages.locked);
        assert(*slot == &send && send.ts_port_ref == 0);
        ++completions;
    } else {
        assert(type == TURNSTILE_WORKLOOPS && !(*slot)->inheritor);
        assert(receive.inheritor != *slot);
    }
    *out = *slot;
    *slot = NULL;
}

#include "sync-ipc.inc"

int dtape_sync_ipc_linux_priority(void *ctx, int *tid, int *priority)
{
    *tid = ctx == &client ? 11 : 12;
    *priority = 20;
    return 0;
}

int dtape_sync_ipc_linux_check(void *owner, void *donor, int values[4])
{
    assert(owner == &worker && (!donor || donor == &client));
    return dtape_sync_ipc_linux_priority(owner, values, values + 1);
}

int dtape_sync_ipc_linux_policy(void *owner, void *donor)
{
    int values[4];
    return dtape_sync_ipc_linux_check(owner, donor, values);
}

static int operation(int op, bool bound, void *out)
{
    int error = dtape_workloop_sync_ipc_backend(op, 7, 123, bound, (uintptr_t)out);
    assert(!space_locked && !reply.locked && !reply.ip_messages.locked);
    assert(!dest.ip_messages.locked && !admission_lock);
    return error;
}

static void setup(int state)
{
    assert(!test_task.sync_ipc_loops && !bound_loops && !worker.refs);
    worker.context = &worker;
    client.context = &client;
    lookups = revalidate_priority = completions = 0;
    send = (struct turnstile){ .refs = 1, .ts_port_ref = 1 };
    receive = (struct turnstile){ .refs = 1, .ts_priority = 20, .inheritor = &send };
    dest = (struct port){ .refs = 2, .send = &send };
    reply = (struct port){ .refs = 1, .receive = &receive, .ip_specialreply = true,
        .ip_messages.imq_srp_owner_thread = &client, .ip_sync_link_state = state,
        .ip_sync_inheritor_port = &dest };
}

static void rejected(int state, int expected, int priority)
{
    setup(state);
    revalidate_priority = priority;
    assert(operation(ATTACH, true, NULL) == expected);
    assert(lookups == (priority ? 2 : 1) && reply.ip_sync_link_state == state);
    assert(reply.refs == 1 && dest.refs == 2 && !completions && send.ts_port_ref == 1);
    assert(receive.inheritor == &send && !test_task.sync_ipc_loops && !worker.refs);
}

/* A second client still owns a destination link. The first client has
 * linked its port but has not yet installed its receive turnstile. */
static void early_handoff(void)
{
    setup(PORT_SYNC_LINK_PORT);
    reply.receive = NULL;
    receive.inheritor = NULL;
    ++send.ts_port_ref;
    ++dest.refs;
    assert(operation(ATTACH, false, NULL) == 0);
    assert(reply.ip_sync_link_state == PORT_SYNC_LINK_WORKLOOP_KNOTE);
    assert(dest.refs == 2 && send.ts_port_ref == 1 && !completions);
    assert(operation(DESTROY, false, NULL) == 0);
    assert(reply.refs == 1 && dest.refs == 2 && send.ts_port_ref == 1);
}

static void handoff(bool bound)
{
    setup(PORT_SYNC_LINK_PORT);
    assert(operation(ATTACH, bound, NULL) == 0 && lookups == 2);
    struct dtape_sync_loop *loop = test_task.sync_ipc_loops;
    assert(loop && loop->notes && reply.ip_sync_link_state == PORT_SYNC_LINK_WORKLOOP_KNOTE);
    assert(reply.ip_sync_inheritor_knote == &loop->notes->kn && reply.refs == 2);
    assert(receive.inheritor == loop->queue.kqwl_turnstile && receive.refs == 1);
    assert(completions == 1 && dest.refs == 1 && !send.refs && !send.ts_port_ref);
    assert(loop->queue.kqwl_turnstile->inheritor == (bound ? &worker : NULL));
    struct bind_detail detail;
    assert(operation(DONATION, false, &detail) == 0 && detail.check == 1 && detail.donor_tid == 11);
    if (!bound)
        assert(operation(BIND, true, NULL) == 0);
    assert(bound_loops == 1 && worker.refs == 1);
    assert(operation(UPDATE_INHERITOR, false, NULL) == 0 && !bound_loops && !worker.refs);
    assert(operation(UPDATE_INHERITOR, true, NULL) == 0 && bound_loops == 1);
    if (bound)
        assert(operation(REMOVE, false, NULL) == 0);
    assert(operation(DESTROY, false, NULL) == 0);
    assert(!test_task.sync_ipc_loops && !bound_loops && !worker.refs);
    assert(reply.ip_sync_link_state == PORT_SYNC_LINK_NO_LINKAGE && !receive.inheritor);
    assert(reply.refs == 1 && receive.refs == 1 && completions == 1 && dest.refs == 1);
}

int main(void)
{
    dtape_sync_ipc_init();
    rejected(PORT_SYNC_LINK_ANY, 2, 0);
    rejected(PORT_SYNC_LINK_WORKLOOP_STASH, 45, 0);
    rejected(PORT_SYNC_LINK_RCV_THREAD, 45, 0);
    handoff(false);
    rejected(PORT_SYNC_LINK_PORT, 45, 21);
    early_handoff();
    handoff(true);
    puts("PASS sync IPC admission, revalidation, handoff, donation and teardown");
    return 0;
}
