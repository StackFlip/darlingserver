#include <assert.h>
#include <darlingserver/duct-tape/sq_state.h>
#include <darlingserver/port-batch.h>

enum { KERN_SUCCESS, KERN_INVALID_ARGUMENT, KERN_INVALID_NAME };
typedef int kern_return_t;
typedef unsigned* ipc_space_t;
static struct { ipc_space_t itk_space; } task;
#define current_task() (&task)

static int mach_port_deallocate(ipc_space_t refs, uint32_t name)
{
	if (name >= 256 || !refs[name])
		return KERN_INVALID_NAME;
	--refs[name];
	return KERN_SUCCESS;
}

static unsigned failures;
#define dtape_log_error(format, index, name, error) do { \
	assert((index) == failures + 2 && (name) == (failures ? UINT32_MAX : 5)); \
	assert((error) == KERN_INVALID_NAME); ++failures; \
} while (0)
struct remote_task { dtape_sq_state_t sq_state; };
typedef struct remote_thread { struct remote_task* task; } *thread_t;
typedef unsigned* thread_state_t;
typedef unsigned mach_msg_type_number_t;
#define dtape_task_for_xnu_task(task) (task)
#define thread_set_state_internal(thread, flavor, state, count) \
    ((void)(thread), (void)(state), (void)(count), (flavor) == 4 ? KERN_SUCCESS : KERN_INVALID_ARGUMENT)
#include BATCH_INC

static void test_batch(void)
{
	unsigned refs[256];
	uint32_t names[257];
	task.itk_space = refs;
	for (unsigned i = 0; i < 256; ++i) {
		refs[i] = 1;
		names[i] = i;
	}
	assert(XSIM_DSERVER_CALLNUM_MACH_PORT_DEALLOCATE_BATCH == 0x58530013U);
	assert(xsim_port_batch_size(256) == sizeof(xsim_port_batch_t));
	assert(xsim_port_batch_size(1) == 8);
	xsim_port_batch_t packet = {.count = 256};
	assert(xsim_port_batch_valid(&packet, sizeof(packet)));
	assert(!xsim_port_batch_valid(&packet, sizeof(packet) - 1));
	assert(!xsim_port_batch_valid(&packet, 0));
	packet.count = 0;
	assert(!xsim_port_batch_valid(&packet, 4));
	packet.count = 257;
	assert(!xsim_port_batch_valid(&packet, sizeof(packet)));
	packet.count = 2;
	assert(!xsim_port_batch_valid(&packet, sizeof(packet)));
	assert(xsim_port_batch_valid(&packet, 12));
	assert(!xsim_port_batch_size(0) && !xsim_port_batch_size(257));
	assert(dtape_mach_port_deallocate_batch(names, 0) == KERN_INVALID_ARGUMENT);
	assert(dtape_mach_port_deallocate_batch(names, 257) == KERN_INVALID_ARGUMENT);
	assert(dtape_mach_port_deallocate_batch(names, 256) == KERN_SUCCESS);
	for (unsigned i = 0; i < 256; ++i)
		assert(refs[i] == 0);
	refs[5] = 2;
	refs[6] = 1;
	uint32_t mixed[] = {5, 5, 5, UINT32_MAX, 6};
	assert(dtape_mach_port_deallocate_batch(mixed, 5) == KERN_INVALID_NAME);
	assert(failures == 2);
	assert(!refs[5] && !refs[6]);
}

int main(void)
{
	dtape_sq_state_t task_state = {0};
	dsq_s_header_t header = {0};
	sq_state_frame(&task_state, true);
	sq_state_dying(&task_state);
	sq_state_signing_changed(&task_state);
	sq_state_attach(&task_state, &header);
	assert(header.flags & DSQ_FLAG_TASK_STATE);
	assert(header.thread_state_dirty == 1);
	assert(header.thread_death_gen == 1 && header.cs_state_gen == 1);
	sq_state_frame(&task_state, true);
	assert(header.thread_state_dirty == 2);
	sq_state_frame(&task_state, false);
	sq_state_frame(&task_state, false);
	assert(!header.thread_state_dirty);
	sq_state_frame(&task_state, true);
	sq_state_latch(&task_state);
	sq_state_latch(&task_state);
	assert(header.thread_state_dirty == 0x80000001u);
	sq_state_frame(&task_state, false);
	sq_state_dying(&task_state);
	sq_state_signing_changed(&task_state);
	assert(header.thread_state_dirty == 0x80000000u);
	assert(header.thread_death_gen == 2 && header.cs_state_gen == 2);
	sq_state_attach(&task_state, NULL);
	sq_state_dying(&task_state);
	assert(header.thread_death_gen == 2);
	sq_state_attach(&task_state, &header);
	assert(header.thread_state_dirty == 0x80000000u && header.thread_death_gen == 3);
	sq_state_sandbox(&task_state, true, false);
	assert(header.sandbox_state_gen == 1);
	sq_state_sandbox(&task_state, true, true);
	assert(!header.sandbox_state_gen);
	sq_state_sandbox(&task_state, false, false);
	assert(!header.sandbox_state_gen);
	sq_state_sandbox(&task_state, true, false);
	assert(header.sandbox_state_gen == 2);
	struct remote_task remote = {0};
	dsq_s_header_t remote_header = {0};
	sq_state_attach(&remote.sq_state, &remote_header);
	struct remote_thread target = {&remote};
	assert(thread_set_state(&target, 1, NULL, 0) == KERN_INVALID_ARGUMENT);
	assert(!remote_header.thread_state_dirty);
	assert(thread_set_state(&target, 4, NULL, 42) == KERN_SUCCESS);
	assert(remote_header.thread_state_dirty == 0x80000000u);
	test_batch();
}
