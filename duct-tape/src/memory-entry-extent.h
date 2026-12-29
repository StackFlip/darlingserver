// The pages that a memory entry covers (mach_make_memory_entry_64) and that a mapping of one covers (mach_vm_map).
#ifndef XSIM_MEMORY_ENTRY_EXTENT_H
#define XSIM_MEMORY_ENTRY_EXTENT_H

#include <stdbool.h>
#include <stdint.h>

struct xsim_entry_extent {
	uint64_t start, size;
};

// The page size a program sees. An emulated arm64 program has the 16 KiB pages of Darwin on arm64 (its loader gives it
// memory in those), also on a server whose own pages are smaller.
static inline uint64_t xsim_task_page_size(bool emulated_arm64, uint64_t server_page_size) {
	const uint64_t arm64_page_size = 16384;
	return emulated_arm64 && server_page_size < arm64_page_size ? arm64_page_size : server_page_size;
}

// False for an empty range and for one that ends past the address space; `extent` is then unchanged.
static inline bool xsim_entry_extent(uint64_t offset, uint64_t size, uint64_t page_size, struct xsim_entry_extent* extent) {
	uint64_t end;
	if (size == 0 || __builtin_add_overflow(offset, size, &end) || __builtin_add_overflow(end, page_size - 1, &end))
		return false;
	extent->start = offset & ~(page_size - 1);
	extent->size = (end & ~(page_size - 1)) - extent->start;
	return true;
}

// An address mask that every address at the start of a task page satisfies, so any place the task gives will do
static inline bool xsim_entry_mask_supported(uint64_t mask, uint64_t task_page_size) {
	return mask < task_page_size && (mask & (mask + 1)) == 0;
}

// What to map of an entry: `size` bytes in server pages from `offset`, with the requested bytes starting at `within`
struct xsim_entry_mapping {
	uint64_t offset, within, size;
};

// Maps whole pages of the task, which finds a mapping by the start of its page. Only the end can be a smaller server page,
// when the entry has no more. False for a range that is empty or not in the entry; `mapping` is then unchanged.
static inline bool xsim_entry_mapping(uint64_t offset, uint64_t size, uint64_t entry_size, uint64_t task_page_size,
	uint64_t server_page_size, struct xsim_entry_mapping* mapping) {
	uint64_t last;
	struct xsim_entry_extent server, task;
	if (__builtin_add_overflow(offset, size, &last) || last > entry_size || !xsim_entry_extent(offset, size, server_page_size, &server))
		return false;
	uint64_t end = server.start + server.size;
	if (xsim_entry_extent(offset, size, task_page_size, &task) && task.start + task.size <= entry_size)
		end = task.start + task.size;
	mapping->offset = offset & ~(task_page_size - 1);
	mapping->within = offset - mapping->offset;
	mapping->size = end - mapping->offset;
	return true;
}

#endif
