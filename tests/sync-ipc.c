/* Guest regression for a receive-only sync wait after request delivery.
 * Build for the guest against libSystem and run with darling exec.
 * The public SDK lacks the private kevent_id ABI and runtime diagnostics. */
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <sys/event.h>

#ifndef MACH_RCV_SYNC_WAIT
#define MACH_RCV_SYNC_WAIT 0x4000
#endif
#define REQUIRE(test) do { \
    if (!(test)) { \
        fprintf(stderr, "FAIL line %d: %s errno=%d\n", __LINE__, #test, errno); \
        exit(1); \
    } \
} while (0)
#define OK(expr) do { \
    int result = (expr); \
    if (result) { \
        fprintf(stderr, "FAIL line %d: %s result=%#x\n", __LINE__, #expr, result); \
        exit(1); \
    } \
} while (0)

struct event {
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    int32_t qos;
    uint64_t udata;
    uint32_t fflags, xflags;
    int64_t data;
    uint64_t ext[4];
};
#ifndef EVFILT_WORKLOOP
#define EVFILT_WORKLOOP (-17)
#endif
enum { WORKLOOP = 0x400, ERROR_EVENTS = 2,
    NOTE_WL_THREAD_REQUEST = 1, NOTE_WL_SYNC_IPC = 0x80000000, DEFAULT_PRIORITY = 0x8ff };

extern int kevent_id(uint64_t, const struct event *, int, struct event *, int, void *, size_t *, unsigned);
extern mach_port_t thread_get_special_reply_port(void);
extern int xsim_workloop_sync_ipc_validate(mach_port_t, uint64_t *);
extern int xsim_workloop_sync_ipc_backend_inspect(uint64_t, uint64_t *);
extern int xsim_workloop_sync_ipc_donation(uint64_t, int *);
extern int xsim_workloop_setup(void (*)(uint64_t *, struct event **, int *), int);
extern int xsim_workloop_destroy(uint64_t);

static mach_port_t dest;
static int received, active, done;
static uint64_t loop = 0x220022;
struct message { mach_msg_header_t h; mach_msg_max_trailer_t trailer; };

static void wait_for(int *flag)
{
    for (int i = 0; i < 3000 && !__atomic_load_n(flag, __ATOMIC_ACQUIRE); ++i) usleep(1000);
    REQUIRE(__atomic_load_n(flag, __ATOMIC_ACQUIRE));
}

static void *client(void *arg)
{
    (void)arg;
    mach_port_t special = thread_get_special_reply_port();
    REQUIRE(MACH_PORT_VALID(special));
    mach_msg_header_t request = {
        .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        .msgh_remote_port = dest, .msgh_local_port = special, .msgh_id = 101,
        .msgh_size = sizeof(request)
    };
    OK(mach_msg(&request, MACH_SEND_MSG, sizeof(request), 0, 0, 0, 0));
    wait_for(&received);
    struct message reply = {0};
    OK(mach_msg(&reply.h, MACH_RCV_MSG | MACH_RCV_SYNC_WAIT | MACH_RCV_TIMEOUT,
        0, sizeof(reply), special, 10000, dest));
    REQUIRE(reply.h.msgh_id == 102);
    OK(mach_port_destroy(mach_task_self(), special));
    return NULL;
}

static void callback(uint64_t *id, struct event **events, int *count)
{
    (void)events;
    REQUIRE(*id == loop && *count > 0);
    *count = 0;
    __atomic_store_n(&active, 1, __ATOMIC_RELEASE);
    wait_for(&done);
}

static uint64_t state(mach_port_t name)
{
    uint64_t bits = 0;
    /* The validation RPC is diagnostic only. Read the right and link bits
     * independently of the actual attach result from kevent_id. */
    (void)xsim_workloop_sync_ipc_validate(name, &bits);
    return bits;
}

static void change(struct event event)
{
    struct event error = {0};
    int n = kevent_id(loop, &event, 1, &error, 1, NULL, NULL, WORKLOOP | ERROR_EVENTS);
    printf("kevent_id filter=%d flags=%#x n=%d error=%lld\n", event.filter, event.flags, n, error.data);
    REQUIRE(n == 0);
}

static void request_worker(void)
{
    change((struct event){ .ident = loop, .filter = EVFILT_WORKLOOP, .flags = EV_ADD,
        .fflags = NOTE_WL_THREAD_REQUEST, .qos = DEFAULT_PRIORITY });
    wait_for(&active);
}

static mach_port_t receive_request(pthread_t *th)
{
    OK(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &dest));
    OK(mach_port_insert_right(mach_task_self(), dest, dest, MACH_MSG_TYPE_MAKE_SEND));
    OK(pthread_create(th, NULL, client, NULL));
    struct message request = {0};
    OK(mach_msg(&request.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(request), dest, 5000, 0));
    REQUIRE(request.h.msgh_id == 101);
    mach_port_t name = request.h.msgh_remote_port;
    uint64_t before = state(name);
    printf("received state=%#llx\n", before);
    REQUIRE(before == 0x10000040000ULL); /* ANY */
    __atomic_store_n(&received, 1, __ATOMIC_RELEASE);
    uint64_t linked = before;
    for (int i = 0; i < 3000 && linked == before; ++i) {
        usleep(1000);
        linked = state(name);
    }
    printf("sync wait state=%#llx\n", linked);
    REQUIRE(linked == 0x10100040000ULL); /* PORT */
    return name;
}

static void run(int bound)
{
    printf("attach %s\n", bound ? "bound" : "unbound");
    if (bound) request_worker();
    pthread_t th;
    mach_port_t name = receive_request(&th);
    struct event note = { .ident = name, .filter = EVFILT_WORKLOOP, .flags = EV_ADD | EV_DISABLE,
        .fflags = NOTE_WL_SYNC_IPC };
    change(note);
    REQUIRE(state(name) == 0x10200040000ULL); /* WORKLOOP_KNOTE */
    uint64_t info[4] = {0};
    OK(xsim_workloop_sync_ipc_backend_inspect(loop, info));
    REQUIRE(info[1] == 1 && !!info[2] == bound);
    int donation[8] = {0};
    OK(xsim_workloop_sync_ipc_donation(loop, donation));
    printf("donors=%d name=%d tid=%d\n", donation[0], donation[1], donation[2]);
    REQUIRE(donation[0] == 1 && (mach_port_t)donation[1] == name);
    if (!bound) request_worker();
    OK(xsim_workloop_sync_ipc_backend_inspect(loop, info));
    printf("notes=%llu owner=%llu bound=%llu\n", info[1], info[2], info[3]);
    REQUIRE(info[1] == 1 && info[2] && info[3]);
    change((struct event){ .ident = loop, .filter = EVFILT_WORKLOOP, .flags = EV_DELETE,
        .fflags = NOTE_WL_THREAD_REQUEST });
    note.flags = EV_DELETE;
    change(note);
    REQUIRE(state(name) == 0x10400040000ULL); /* NO_LINKAGE */
    __atomic_store_n(&done, 1, __ATOMIC_RELEASE);
    mach_msg_header_t answer = { .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
        .msgh_size = sizeof(answer), .msgh_remote_port = name, .msgh_id = 102 };
    OK(mach_msg(&answer, MACH_SEND_MSG, sizeof(answer), 0, 0, 0, 0));
    OK(pthread_join(th, NULL));
    OK(mach_port_destroy(mach_task_self(), dest));
    for (int i = 0; i < 1000; ++i) {
        OK(xsim_workloop_sync_ipc_backend_inspect(loop, info));
        if (!info[0]) break;
        usleep(1000);
    }
    REQUIRE(!info[0] && !info[1] && !info[2] && !info[3]);
    /* The runtime may retire the empty loop when the callback returns. */
    int rc = xsim_workloop_destroy(loop);
    REQUIRE(!rc || rc == ENOENT);
    puts("PASS sync IPC relink, bind, detach, reply, destination destroyed, no backend loops");
}

int main(void)
{
    setbuf(stdout, NULL);
    OK(xsim_workloop_setup(callback, 0));
    run(0);
    ++loop;
    received = active = done = 0;
    run(1);
    return 0;
}
