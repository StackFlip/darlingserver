/* Opaque modern Mach auxiliary bytes belong to the actual ipc_kmsg. The
 * pinned XNU still owns rights, queues, timeouts, pseudo-copyout and disposal.
 * Header normalization, EOF and legacy omission follow XNU f6217f891a.
 */
#include <darlingserver/duct-tape/thread.h>
#include <ipc/ipc_kmsg.h>
#include <kern/kalloc.h>
#include <kern/misc_protos.h>
#include <mach/mach_traps.h>

#define AUX_MAX 1024 /* pinned modern ipc/ipc_policy.h */
#define AUX_TOO_SMALL 0x10000018
#define AUX_TOO_LARGE 0x10000019
#define RCV_INVALID_ARGUMENTS 0x10004013
struct aux_header { uint32_t size, reserved; };
/* Diagnostic lifetime counts: actual allocation/free events only. */
uint64_t xsim_aux_allocations, xsim_aux_releases;

static struct xsim_mach_aux_context* context(thread_t thread)
{
    dtape_thread_t* actual = dtape_thread_for_xnu_thread(thread);
    return actual ? actual->mach_aux_context : NULL;
}

void xsim_mach_aux_free(ipc_kmsg_t kmsg)
{
    if (!kmsg->ikm_aux_data) return;
    kheap_free(KHEAP_DATA_BUFFERS, kmsg->ikm_aux_data, kmsg->ikm_aux_size);
    kmsg->ikm_aux_data = NULL;
    kmsg->ikm_aux_size = 0;
    __atomic_fetch_add(&xsim_aux_releases, 1, __ATOMIC_RELAXED);
}

mach_msg_return_t xsim_mach_aux_copyin(ipc_kmsg_t kmsg, uint64_t message)
{
    struct xsim_mach_aux_context* ctx = context(current_thread());
    if (!ctx || ctx->receiving || ctx->send_msg != message || !ctx->send_aux_size)
        return MACH_MSG_SUCCESS;
    uint32_t size = ctx->send_aux_size;
    if (size < sizeof(struct aux_header)) return AUX_TOO_SMALL;
    if (size > AUX_MAX) return AUX_TOO_LARGE;
    void* bytes = kheap_alloc(KHEAP_DATA_BUFFERS, size, Z_WAITOK);
    if (!bytes) return MACH_SEND_NO_BUFFER;
    kmsg->ikm_aux_data = bytes;
    kmsg->ikm_aux_size = size;
    __atomic_fetch_add(&xsim_aux_allocations, 1, __ATOMIC_RELAXED);
    *(struct aux_header*)bytes = (struct aux_header){size, 0};
    /* The user's header is reconstructed, not trusted/copied. */
    if (ctx->send_aux > UINT64_MAX - size || (size > sizeof(struct aux_header) &&
        copyinmsg(ctx->send_aux + sizeof(struct aux_header),
                  (char*)bytes + sizeof(struct aux_header), size - sizeof(struct aux_header))))
        return MACH_SEND_INVALID_DATA;
    return MACH_MSG_SUCCESS;
}

void xsim_mach_aux_begin_receive(void)
{
    struct xsim_mach_aux_context* ctx = context(current_thread());
    if (ctx) ctx->receiving = true;
}

bool xsim_mach_aux_too_large(ipc_kmsg_t kmsg, thread_t receiver, uint32_t main_size)
{
    struct xsim_mach_aux_context* ctx = context(receiver);
    if (!ctx || !ctx->receiving) return false; /* genuine legacy omission */
    ctx->required_aux_size = kmsg->ikm_aux_size;
    if (ctx->linear)
        return main_size > ctx->main_capacity || kmsg->ikm_aux_size > ctx->main_capacity - main_size;
    return ctx->recv_aux_size && kmsg->ikm_aux_size > ctx->recv_aux_size;
}

uint32_t xsim_mach_aux_linear_size(ipc_kmsg_t kmsg)
{
    struct xsim_mach_aux_context* ctx = context(current_thread());
    return ctx && ctx->receiving && ctx->linear ? kmsg->ikm_aux_size : 0;
}

mach_msg_return_t xsim_mach_aux_copyout(ipc_kmsg_t kmsg, uint64_t main_address, uint32_t main_size)
{
    struct xsim_mach_aux_context* ctx = context(current_thread());
    if (!ctx) return MACH_MSG_SUCCESS; /* omit only on actual consumption */
    uint64_t address;
    uint32_t capacity;
    if (!ctx->receiving) { /* genuine send failure pseudo-copyout */
        address = ctx->send_aux; capacity = ctx->send_aux_size;
    } else if (ctx->linear) {
        address = main_address + main_size;
        capacity = ctx->main_capacity >= main_size ? ctx->main_capacity - main_size : 0;
    } else {
        address = ctx->recv_aux; capacity = ctx->recv_aux_size;
    }
    if (!address || kmsg->ikm_aux_size > capacity) return MACH_MSG_SUCCESS;
    struct aux_header eof = {0, 0};
    void* bytes = kmsg->ikm_aux_data;
    uint32_t size = kmsg->ikm_aux_size;
    if (!size) {
        if (ctx->linear) return MACH_MSG_SUCCESS;
        if (capacity < sizeof(eof)) return MACH_MSG_SUCCESS;
        bytes = &eof; size = sizeof(eof);
    }
    if (copyoutmsg(bytes, address, size)) return MACH_RCV_INVALID_DATA;
    ctx->delivered_aux_size = size;
    return MACH_MSG_SUCCESS;
}

kern_return_t xsim_mach_msg_aux(task_t task, uint64_t message, uint32_t option,
    uint32_t send_size, uint32_t receive_size, uint32_t receive_port,
    uint32_t timeout, uint32_t priority, uint64_t receive_message,
    uint64_t send_aux, uint32_t send_aux_size, uint64_t receive_aux,
    uint32_t receive_aux_size, int32_t* result)
{
    if (task == TASK_NULL || task != current_task()) return KERN_INVALID_ARGUMENT;
    if ((option & MACH_SEND_MSG) && send_aux_size) {
        if (!send_aux) { *result = MACH_SEND_INVALID_DATA; return KERN_SUCCESS; }
        if (send_aux_size < 8) { *result = AUX_TOO_SMALL; return KERN_SUCCESS; }
        if (send_aux_size > AUX_MAX) { *result = AUX_TOO_LARGE; return KERN_SUCCESS; }
    }
    if ((option & MACH_RCV_MSG) && receive_aux_size && (!receive_aux || receive_aux_size < 8)) {
        *result = RCV_INVALID_ARGUMENTS; return KERN_SUCCESS;
    }
    dtape_thread_t* actual = dtape_thread_for_xnu_thread(current_thread());
    if (!actual) return KERN_INVALID_ARGUMENT;
    struct xsim_mach_aux_context ctx = {
        .send_msg = message, .send_aux = send_aux, .send_aux_size = send_aux_size,
        .recv_aux = receive_aux, .recv_aux_size = receive_aux_size,
        .main_capacity = receive_size,
    };
    struct xsim_mach_aux_context* previous = actual->mach_aux_context;
    actual->mach_aux_context = &ctx;
    struct mach_msg_overwrite_trap_args arguments = {
        .msg = message, .option = option, .send_size = send_size,
        .rcv_size = receive_size, .rcv_name = receive_port, .timeout = timeout,
        .priority = priority, .rcv_msg = receive_message,
    };
    *result = mach_msg_overwrite_trap(&arguments);
    if (*result == MACH_RCV_TOO_LARGE && (option & MACH_RCV_LARGE) && receive_aux_size &&
        copyout(&ctx.required_aux_size, receive_aux, sizeof(ctx.required_aux_size)))
        *result = MACH_RCV_INVALID_DATA;
    actual->mach_aux_context = previous;
    return KERN_SUCCESS;
}
