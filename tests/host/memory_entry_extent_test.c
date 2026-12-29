// The pages a memory entry covers. Contract: XNU rounds the range of mach_make_memory_entry_64() to the pages of the
// map it is made from (vm_memory_entry.c, VM_MAP_PAGE_MASK(target_map)), and mach_vm_map() refuses a range that is
// larger than the entry (KERN_INVALID_ARGUMENT) and maps whole pages. libxpc maps the data it receives in whole pages of its own size.
#include <memory-entry-extent.h>

#include <stdio.h>

static int failures;

#define CHECK(condition) \
	do { \
		if (!(condition)) { \
			fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
			++failures; \
		} \
	} while (0)

int main(void) {
	struct xsim_entry_extent extent = {7, 7};

	// an x86_64 program on an x86-64 server keeps 4 KiB pages; an arm64 one has 16 KiB pages
	CHECK(xsim_task_page_size(false, 4096) == 4096);
	CHECK(xsim_task_page_size(true, 4096) == 16384);
	// a server whose own pages are larger cannot share less than one of them
	CHECK(xsim_task_page_size(true, 65536) == 65536);

	// 88560 bytes: 0x16000 in 4 KiB pages, 0x18000 in 16 KiB pages
	CHECK(xsim_entry_extent(0x48ec3c000, 88560, 4096, &extent) && extent.start == 0x48ec3c000 && extent.size == 0x16000);
	CHECK(xsim_entry_extent(0x48ec3c000, 88560, 16384, &extent) && extent.start == 0x48ec3c000 && extent.size == 0x18000);
	// a range inside a page covers that page, a range over a boundary both
	CHECK(xsim_entry_extent(0x10005010, 16, 16384, &extent) && extent.start == 0x10004000 && extent.size == 0x4000);
	CHECK(xsim_entry_extent(0x10007ff8, 16, 16384, &extent) && extent.start == 0x10004000 && extent.size == 0x8000);
	// whole pages stay as they are
	CHECK(xsim_entry_extent(0x10004000, 0x8000, 16384, &extent) && extent.start == 0x10004000 && extent.size == 0x8000);

	// nothing to share, or a range past the end of the address space: refused, and the output is left alone
	extent = (struct xsim_entry_extent){7, 7};
	CHECK(!xsim_entry_extent(0x10004000, 0, 16384, &extent));
	CHECK(!xsim_entry_extent(UINT64_MAX - 8, 16, 16384, &extent));
	CHECK(!xsim_entry_extent(UINT64_MAX - 100, 50, 16384, &extent));
	CHECK(extent.start == 7 && extent.size == 7);

	// A mask for the start of a page: XNU and libsystem_kernel use the pages of the program, vm_page_mask
	CHECK(xsim_entry_mask_supported(0, 4096) && xsim_entry_mask_supported(4095, 4096) && !xsim_entry_mask_supported(16383, 4096));
	CHECK(xsim_entry_mask_supported(16383, 16384) && xsim_entry_mask_supported(4095, 16384) && !xsim_entry_mask_supported(32767, 16384));
	CHECK(!xsim_entry_mask_supported(4096, 16384) && !xsim_entry_mask_supported(16382, 16384) && !xsim_entry_mask_supported(UINT64_MAX, 16384));

	// Mapping 88560 bytes of a 0x18000 entry gives an arm64 program all of its last page, an x86_64 one only 4 KiB pages.
	struct xsim_entry_mapping mapping = {7, 7, 7};
	CHECK(xsim_entry_mapping(0, 88560, 0x18000, 16384, 4096, &mapping) && mapping.offset == 0 && mapping.within == 0 && mapping.size == 0x18000);
	CHECK(xsim_entry_mapping(0, 88560, 0x18000, 4096, 4096, &mapping) && mapping.size == 0x16000);
	// an entry made by an x86_64 program can end inside that page: only what it has is mapped
	CHECK(xsim_entry_mapping(0, 88560, 0x16000, 16384, 4096, &mapping) && mapping.size == 0x16000);
	// data that does not start on a page
	CHECK(xsim_entry_mapping(0x5010, 16, 0x8000, 16384, 4096, &mapping) && mapping.offset == 0x4000 && mapping.within == 0x1010 && mapping.size == 0x4000);
	CHECK(xsim_entry_mapping(0x5010, 16, 0x8000, 4096, 4096, &mapping) && mapping.offset == 0x5000 && mapping.within == 0x10 && mapping.size == 0x1000);
	// both: the page of the program starts before the data and the entry ends inside it
	CHECK(xsim_entry_mapping(0x5010, 16, 0x6000, 16384, 4096, &mapping) && mapping.offset == 0x4000 && mapping.within == 0x1010 && mapping.size == 0x2000);
	// refused: nothing, more than the entry has, and an overflow
	mapping = (struct xsim_entry_mapping){7, 7, 7};
	CHECK(!xsim_entry_mapping(0, 0, 0x18000, 16384, 4096, &mapping));
	CHECK(!xsim_entry_mapping(0, 0x18001, 0x18000, 16384, 4096, &mapping));
	CHECK(!xsim_entry_mapping(0x18000, 1, 0x18000, 16384, 4096, &mapping));
	CHECK(!xsim_entry_mapping(16, UINT64_MAX - 8, 0x18000, 16384, 4096, &mapping));
	CHECK(!xsim_entry_mapping(0, UINT64_MAX - 8, UINT64_MAX, 16384, 4096, &mapping));
	CHECK(mapping.offset == 7 && mapping.within == 7 && mapping.size == 7);

	if (!failures)
		puts("memory_entry_extent: PASS");
	return failures != 0;
}
