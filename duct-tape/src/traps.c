#include <darlingserver/duct-tape.h>

#include <mach/mach_traps.h>
#include <darlingserver/mach-profile.h>

// Count only observations already made by the normal trap. A blocked
// receive leaves by continuation and stays in the residual "other" bucket.
bool dtape_profile_mach_begin(uint32_t option) {
	if (!dserver_profile_mach_msg()) return false;
	dserver_count_mach_msg(DTAPE_MACH_TOTAL);
	const uint32_t direction = option & (MACH_SEND_MSG | MACH_RCV_MSG);
	if (direction == (MACH_SEND_MSG | MACH_RCV_MSG)) {
		dserver_count_mach_msg(DTAPE_MACH_COMBINED);
		return false;
	}
	return direction != 0;
}

void dtape_profile_mach_send(uint32_t bits, bool kernel) {
	if (bits & MACH_MSGH_BITS_COMPLEX) dserver_count_mach_msg(DTAPE_MACH_COMPLEX);
	else if (kernel) dserver_count_mach_msg(DTAPE_MACH_KERNEL);
	else if (bits == MACH_MSG_TYPE_COPY_SEND) dserver_count_mach_msg(DTAPE_MACH_COPY_SEND);
}

void dtape_profile_mach_receive(uint32_t option, uint32_t timeout, int result, bool complex_message) {
	if (result == MACH_RCV_TIMED_OUT && (option & MACH_RCV_TIMEOUT) && timeout == 0)
		dserver_count_mach_msg(DTAPE_MACH_EMPTY_POLL);
	else if (result == MACH_MSG_SUCCESS)
		dserver_count_mach_msg(complex_message ? DTAPE_MACH_COMPLEX : DTAPE_MACH_IMMEDIATE);
}

uint32_t dtape_task_self_trap(void) {
	return task_self_trap(NULL);
};

uint32_t dtape_host_self_trap(void) {
	return host_self_trap(NULL);
};

uint32_t dtape_thread_self_trap(void) {
	return thread_self_trap(NULL);
};

uint32_t dtape_mach_reply_port(void) {
	return mach_reply_port(NULL);
};

uint32_t dtape_thread_get_special_reply_port(void) {
	return thread_get_special_reply_port(NULL);
};

uint32_t dtape_mk_timer_create(void) {
	return mk_timer_create_trap(NULL);
};

int dtape_host_create_mach_voucher(uint32_t host, uint64_t recipes, int32_t recipes_size, uint64_t voucher) {
	struct host_create_mach_voucher_args args = {
		.host = host,
		.recipes = (mach_voucher_attr_raw_recipe_array_t)(uintptr_t)recipes,
		.recipes_size = recipes_size,
		.voucher = voucher,
	};
	return host_create_mach_voucher_trap(&args);
}

int dtape_mach_voucher_extract_attr_recipe(uint32_t voucher_name, uint32_t key, uint64_t recipe, uint64_t recipe_size) {
	struct mach_voucher_extract_attr_recipe_args args = {
		.voucher_name = voucher_name,
		.key = key,
		.recipe = (mach_voucher_attr_raw_recipe_t)(uintptr_t)recipe,
		.recipe_size = recipe_size,
	};
	return mach_voucher_extract_attr_recipe_trap(&args);
}

int dtape_mach_msg_overwrite_aux(uint64_t msg, int32_t option, uint32_t send_size, uint32_t rcv_size,
	uint32_t rcv_name, uint32_t timeout, uint32_t priority, uint64_t rcv_msg, uint64_t send_auxiliary,
	uint32_t send_auxiliary_size, uint64_t rcv_auxiliary, uint32_t rcv_auxiliary_size, bool rcv_vector)
{
	struct mach_msg_overwrite_trap_args args = {
		.msg = msg,
		.option = option,
		.send_size = send_size,
		.rcv_size = rcv_size,
		.rcv_name = rcv_name,
		.timeout = timeout,
		.priority = priority,
		.rcv_msg = rcv_msg,
		.send_auxiliary = send_auxiliary,
		.rcv_auxiliary = rcv_auxiliary,
		.send_auxiliary_size = send_auxiliary_size,
		.rcv_auxiliary_size = rcv_auxiliary_size,
		.rcv_vector = rcv_vector,
	};
	return mach_msg_overwrite_trap(&args);
}

DSERVER_DTAPE_DEFS;
