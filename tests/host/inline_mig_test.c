// Exercise the real admission code with a task and kernel port fixture.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef uint32_t mach_msg_size_t;
typedef int32_t mach_msg_id_t;
typedef struct {
	uint32_t msgh_bits, msgh_size, msgh_remote_port, local, voucher;
	mach_msg_id_t msgh_id;
} mach_msg_user_header_t;
typedef struct { uint32_t count; } mach_msg_body_t;
typedef struct { bool full; int imq_messages; } queue_t;
typedef struct port { queue_t ip_messages; } *ipc_port_t;
typedef struct entry { unsigned ie_bits; ipc_port_t ie_object; } *ipc_entry_t;
typedef ipc_entry_t ipc_space_t;
typedef struct { struct { bool active; ipc_space_t itk_space; } xnu_task; } dtape_task_t;
typedef void* ipc_kmsg_t;
enum {
	MACH_SEND_MSG = 1, MACH_RCV_MSG = 2, MACH_SEND_TIMEOUT = 16, MACH_SEND_ALWAYS = 65536,
	MACH_MSG_TYPE_MOVE_SEND_ONCE = 18, MACH_MSG_TYPE_MAKE_SEND_ONCE = 21,
	MACH_PORT_TYPE_SEND = 1, MACH_PORT_TYPE_SEND_ONCE = 2, MACH_PORT_TYPE_RECEIVE = 4,
	MACH_PORT_TYPE_PORT_SET = 8, MACH_MSG_PORT_DESCRIPTOR = 0, MACH_MSG_GUARDED_PORT_DESCRIPTOR = 4,
	IKOT_NONE = 0
};
#define MACH_MSG_OPTION_USER (~MACH_SEND_ALWAYS)
#define MACH_MSGH_BITS_COMPLEX 0x80000000u
#define MACH_MSGH_BITS_REMOTE(bits) ((bits) & 255)
#define MACH_PORT_VALID(name) ((name) != 0)
#define IS_NULL NULL
#define IKM_NULL NULL
#define is_read_lock(s) ((void)(s))
#define is_read_unlock(s) ((void)(s))
#define is_active(s) true
#define ipc_entry_lookup(s, name) (s)
#define ip_lock(p) ((void)(p))
#define ip_unlock(p) ((void)(p))
#define ip_active(p) true
#define ip_kotype(p) 1
#define imq_full(q) ((q)->full)
#define imq_lock(q) ((void)(q))
#define imq_unlock(q) ((void)(q))
#define ipc_kmsg_queue_first(q) ((void)(q), NULL)
#define dtape_kmsg_is_port_only(k) true
#include "inline.inc"

int main(void)
{
	struct { mach_msg_user_header_t hdr; uint32_t count; uint8_t descriptor[16]; } msg = {
		.hdr = { .msgh_remote_port = 1, .msgh_bits = 19 }
	};
	struct port port = {0};
	struct entry entry = {MACH_PORT_TYPE_SEND, &port};
	dtape_task_t task = {{true, &entry}};
	const int denied[] = {716207, 716208, 3612, 3402, -1};
	const unsigned options[] = {1, 1 | MACH_SEND_TIMEOUT, 1 | MACH_SEND_ALWAYS,
		3 | 0x4000 /* sync wait */, 3 | 0x800 /* voucher */};
	for (unsigned i = 0; i < sizeof(denied)/sizeof(*denied); ++i) {
		msg.hdr.msgh_id = denied[i];
		for (unsigned j = 0; j < sizeof(options)/sizeof(*options); ++j)
			assert(!dtape_mach_msg_can_run_inline(&task, options[j], 24, 0, 0, &msg, 24));
	}
	msg.hdr.msgh_id = 3603;
	assert(dtape_mach_msg_can_run_inline(&task, MACH_SEND_MSG, 24, 0, 0, &msg, 24));
	port.ip_messages.full = true;
	assert(!dtape_mach_msg_can_run_inline(&task, MACH_SEND_MSG | MACH_SEND_ALWAYS, 24, 0, 0, &msg, 24));
	assert(!dtape_mach_msg_can_run_inline(&task, MACH_SEND_MSG | MACH_SEND_TIMEOUT, 24, 1, 0, &msg, 24));
	port.ip_messages.full = false;
	msg.hdr.msgh_bits |= MACH_MSGH_BITS_COMPLEX;
	msg.count = 1;
	msg.descriptor[11] = 1; // out-of-line memory
	assert(!dtape_mach_msg_can_run_inline(&task, MACH_SEND_MSG, sizeof(msg), 0, 0, &msg, sizeof(msg)));
	entry.ie_bits = MACH_PORT_TYPE_PORT_SET;
	assert(!dtape_mach_msg_can_run_inline(&task, MACH_RCV_MSG, 0, 0, 1, NULL, 0));
}
