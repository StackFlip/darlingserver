#!/usr/bin/env bash
# Build the real xsim/vm_remap.h and dtape_descriptor_for_region() from duct-tape/src/memory.c.
# Check that shared remaps reuse existing objects, even when the source contains several mappings.
# Usage: tests/remap-shared-subrange.sh [git revision]
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ $# -ge 1 ]]; then
    source=$(git -C "$root" show "$1:duct-tape/src/memory.c")
    remap=$(git -C "$root" show "$1:xsim/vm_remap.h")
else
    source=$(cat "$root/duct-tape/src/memory.c")
    remap=$(cat "$root/xsim/vm_remap.h")
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat >"$work/harness.c" <<'C'
#define _GNU_SOURCE
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL: %s (line %d)\n", #c, __LINE__); exit(1); } } while (0)
/* Values from duct-tape/xnu/osfmk/mach/kern_return.h, mach/vm_prot.h and mach/vm_statistics.h. */
#define KERN_SUCCESS 0
#define KERN_INVALID_ADDRESS 1
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define KERN_RESOURCE_SHORTAGE 6
#define KERN_NO_SPACE 3
#define KERN_NOT_SUPPORTED 46
#define VM_PROT_NONE 0
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define VM_PROT_ALL 7
#define VM_FLAGS_ANYWHERE 0x0001
#define VM_FLAGS_OVERWRITE 0x4000
#define VM_FLAGS_RETURN_DATA_ADDR 0x100000
#define VM_FLAGS_ALIAS_MASK 0xff000000
#define VM_INHERIT_SHARE 0
#define VM_INHERIT_COPY 1
#define VM_INHERIT_NONE 2
#define VM_INHERIT_DEFAULT 0
#define TRUE 1
#define IP_NULL NULL
#define FALSE 0
typedef int kern_return_t, vm_prot_t, boolean_t;
typedef unsigned int vm_inherit_t;
typedef uint64_t mach_vm_offset_t, mach_vm_size_t, vm_map_address_t;
/* duct-tape/include/darlingserver/duct-tape/types.h */
typedef enum { dtape_memory_protection_read = 1 << 0, dtape_memory_protection_write = 1 << 1, dtape_memory_protection_execute = 1 << 2 } dtape_memory_protection_t;
typedef struct { uintptr_t start_address; uint64_t page_count, map_offset; dtape_memory_protection_t protection; bool shared; uint32_t dev_major, dev_minor; uint64_t inode; } dtape_memory_region_info_t;
typedef enum { dtape_memory_flag_none = 0, dtape_memory_flag_fixed = 1 << 0, dtape_memory_flag_overwrite = 1 << 1 } dtape_memory_flags_t;

/* Stand-ins for the shared-entry bookkeeping (an RB tree in darlingserver; a sorted array is enough here). */
typedef struct { int refcount; int memfd; uint64_t size; } dtape_map_shared_descriptor_t;
typedef struct dtape_map_shared_entry { uint64_t address, size, page_offset; dtape_map_shared_descriptor_t* descriptor; } dtape_map_shared_entry_t;
struct entry_set { size_t count; dtape_map_shared_entry_t* entries[16]; };
#define RB_FOREACH(entry, name, set) for (size_t i_ = 0; i_ < (set)->count && ((entry) = (set)->entries[i_], 1); i_++)
#define RB_REMOVE(name, set, entry) do { size_t at_ = 0; while ((set)->entries[at_] != (entry)) at_++; \
    for ((set)->count--; at_ < (set)->count; at_++) (set)->entries[at_] = (set)->entries[at_ + 1]; } while (0)
struct dtape_task { void* context; };
typedef struct dtape_map { struct dtape_task* dtape_task; struct entry_set shared_entries; size_t shared_entry_count; uint64_t max_offset; int shared_entry_lock; } dtape_map_t, *vm_map_t;
static void dtape_mutex_lock(int* m) { (void)m; }
static void dtape_mutex_unlock(int* m) { (void)m; }

static uint64_t page_size(void) { return (uint64_t)sysconf(_SC_PAGESIZE); }
static uint64_t dtape_byte_count_to_page_count_round_down(uint64_t bytes) { return bytes / page_size(); }

static dtape_map_shared_descriptor_t* dtape_map_shared_descriptor_create(int memfd, uint64_t size) {
    dtape_map_shared_descriptor_t* desc = malloc(sizeof(*desc));
    desc->refcount = 1;
    desc->memfd = memfd;
    desc->size = size;
    return desc;
}
static void dtape_map_shared_descriptor_retain(dtape_map_shared_descriptor_t* desc) { desc->refcount++; }
static void dtape_map_shared_descriptor_release(dtape_map_shared_descriptor_t* desc) {
    if (--desc->refcount == 0) {
        close(desc->memfd);
        free(desc);
    }
}
static dtape_map_shared_entry_t* dtape_map_shared_entry_create(uint64_t address, uint64_t size, uint64_t page_offset, dtape_map_shared_descriptor_t* desc) {
    dtape_map_shared_entry_t* entry = malloc(sizeof(*entry));
    *entry = (dtape_map_shared_entry_t){ address, size, page_offset, desc };
    dtape_map_shared_descriptor_retain(desc);
    return entry;
}
static void dtape_map_shared_entry_destroy(dtape_map_shared_entry_t* entry) {
    dtape_map_shared_descriptor_release(entry->descriptor);
    free(entry);
}
static dtape_map_shared_entry_t* last_inserted;
static struct entry_set* tracked_entries;
static void dtape_map_insert_shared_entry_locked(dtape_map_t* map, dtape_map_shared_entry_t* entry) {
    struct entry_set* set = &map->shared_entries;
    size_t i = set->count++;
    CHECK(set->count <= sizeof(set->entries) / sizeof(*set->entries));
    while (i > 0 && set->entries[i - 1]->address > entry->address) {
        set->entries[i] = set->entries[i - 1];
        i--;
    }
    set->entries[i] = entry;
    last_inserted = entry;
    map->shared_entry_count++;
}
static void dtape_map_insert_shared_entry(dtape_map_t* map, dtape_map_shared_entry_t* entry) {
    dtape_map_insert_shared_entry_locked(map, entry);
}

static uint64_t dtape_region_device(const dtape_memory_region_info_t* region) { return makedev(region->dev_major, region->dev_minor); }

static dtape_map_shared_descriptor_t* dtape_map_shared_descriptor_find(uint64_t device, uint64_t inode) {
    for (size_t i = 0; i < tracked_entries->count; ++i) {
        dtape_map_shared_descriptor_t* desc = tracked_entries->entries[i]->descriptor;
        struct stat st;
        CHECK(fstat(desc->memfd, &st) == 0);
        if (st.st_dev == device && st.st_ino == inode) {
            dtape_map_shared_descriptor_retain(desc);
            return desc;
        }
    }
    return NULL;
}

/* The "task" is this process: its memory is accessed directly. */
/* Where the next "anywhere" mapping goes, if set: lets the test place it the way Linux places it in a guest. */
static uintptr_t next_anywhere;
static bool fail_second_piece;
static uintptr_t remap_reservation;
static bool hook_region_info(void* ctx, uintptr_t address, dtape_memory_region_info_t* info) {
    (void)ctx;
    FILE* maps = fopen("/proc/self/maps", "r");
    CHECK(maps);
    char line[1024], perms[5];
    unsigned long start, end, offset, inode;
    unsigned major, minor;
    bool found = false;
    while (fgets(line, sizeof(line), maps)) {
        if (sscanf(line, "%lx-%lx %4s %lx %x:%x %lu", &start, &end, perms, &offset,
                &major, &minor, &inode) != 7 || address < start || address >= end)
            continue;
        int prot = (perms[0] == 'r' ? dtape_memory_protection_read : 0) |
            (perms[1] == 'w' ? dtape_memory_protection_write : 0) |
            (perms[2] == 'x' ? dtape_memory_protection_execute : 0);
        *info = (dtape_memory_region_info_t){start, (end - start) / page_size(), offset,
            prot, perms[3] == 's', major, minor, inode};
        found = true;
        break;
    }
    fclose(maps);
    return found;
}
static uintptr_t hook_map_file(void* ctx, int fd, uint64_t page_count, int prot, uintptr_t address, uint64_t page_offset, dtape_memory_flags_t flags) {
    (void)ctx;
    if (fail_second_piece && address == remap_reservation + page_size()) {
        dtape_memory_region_info_t first_piece;
        CHECK(remap_reservation && hook_region_info(NULL, remap_reservation, &first_piece) && first_piece.shared);
        return 0;
    }
    if (!(flags & dtape_memory_flag_fixed) && next_anywhere) {
        address = next_anywhere;
        flags |= dtape_memory_flag_fixed;
        next_anywhere = 0;
    }
    void* p = mmap((void*)address, page_count * page_size(), prot, MAP_SHARED | ((flags & dtape_memory_flag_fixed) ? MAP_FIXED : 0), fd, page_offset * page_size());
    return p == MAP_FAILED ? 0 : (uintptr_t)p;
}
static int hook_free_pages(void* ctx, uintptr_t address, size_t count) {
    return munmap((void*)address, count * page_size());
}
static int hook_remap_info(void* ctx, uintptr_t address, dtape_memory_region_info_t* info, int* maximum, int* inheritance) {
    if (!hook_region_info(ctx, address, info))
        return KERN_INVALID_ADDRESS;
    *maximum = VM_PROT_ALL;
    *inheritance = VM_INHERIT_COPY;
    return KERN_SUCCESS;
}
static int hook_remap_file(void* ctx, int fd, size_t count, int prot, uintptr_t address, size_t page_offset, int flags, int copy, int inheritance, uintptr_t* mapped) {
    (void)inheritance;
    CHECK(!copy);
    *mapped = hook_map_file(ctx, fd, count, prot, address, page_offset, flags);
    return *mapped ? KERN_SUCCESS : KERN_FAILURE;
}
static uintptr_t hook_allocate_pages(void* ctx, size_t count, int prot, uintptr_t address, dtape_memory_flags_t flags) {
    (void)ctx;
    int mmap_flags = MAP_PRIVATE | MAP_ANONYMOUS;
    if (flags & dtape_memory_flag_fixed)
        mmap_flags |= (flags & dtape_memory_flag_overwrite) ? MAP_FIXED : MAP_FIXED_NOREPLACE;
    void* p = mmap((void*)address, count * page_size(), prot, mmap_flags, -1, 0);
    if (p == MAP_FAILED)
        return 0;
    if (fail_second_piece)
        remap_reservation = (uintptr_t)p;
    return (uintptr_t)p;
}
static struct {
    bool (*task_get_memory_region_info)(void*, uintptr_t, dtape_memory_region_info_t*);
    uintptr_t (*task_allocate_pages)(void*, size_t, int, uintptr_t, dtape_memory_flags_t);
    int (*task_free_pages)(void*, uintptr_t, size_t);
    int (*task_remap_info)(void*, uintptr_t, dtape_memory_region_info_t*, int*, int*);
    int (*task_remap_file)(void*, int, size_t, int, uintptr_t, size_t, int, int, int, uintptr_t*);
} hooks = { hook_region_info, hook_allocate_pages, hook_free_pages, hook_remap_info, hook_remap_file }, *dtape_hooks = &hooks;
static kern_return_t copyinmap(vm_map_t map, uintptr_t from, void* to, size_t length) {
    (void)map;
    memcpy(to, (void*)from, length);
    return KERN_SUCCESS;
}
/* Dropping entries the task no longer maps is tested by remap-record-sweep.sh. */
static __attribute__((unused)) void dtape_map_sweep_shared_entries(dtape_map_t* map, uint64_t address, uint64_t size) { (void)map; (void)address; (void)size; }
C
sed -n '/^static dtape_map_shared_descriptor_t\* dtape_descriptor_for_region(/,/^};$/p' <<<"$source" >>"$work/harness.c"
printf '%s\n' "$remap" >>"$work/harness.c"
cat >>"$work/harness.c" <<'C'

static kern_return_t remap_external(vm_map_t target, mach_vm_offset_t* address, mach_vm_size_t size, mach_vm_offset_t mask, int flags,
        vm_map_t map, mach_vm_offset_t source, vm_prot_t* cur, vm_prot_t* max, vm_inherit_t inherit) {
    return mach_vm_remap_external_xsim_unlocked(target, address, size, mask, flags, map, source, FALSE, cur, max, inherit);
}

static kern_return_t remap(vm_map_t map, mach_vm_offset_t* address, mach_vm_size_t size, mach_vm_offset_t source) {
    vm_prot_t cur = VM_PROT_NONE, max = VM_PROT_NONE;
    *address = 0;
    return remap_external(map, address, size, 0, VM_FLAGS_ANYWHERE, map, source, &cur, &max, 0);
}

int main(void) {
    const uint64_t ps = page_size();
    struct dtape_task task = { NULL };
    dtape_map_t map = { .dtape_task = &task, .max_offset = 1ull << 47 };
    tracked_entries = &map.shared_entries;

    /* Linux places a new mapping directly below the previous one, so in a guest the first remap
       ends where the source begins. Reserve room for that layout: [first remap][source]. */
    char* reserved = mmap(NULL, 4 * ps, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(reserved != MAP_FAILED);
    char* src = mmap(reserved + 2 * ps, 2 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(src == reserved + 2 * ps);
    memset(src, 'a', ps);
    memset(src + ps, 'b', ps);

    /* The first remap shares the whole two-page region (the source becomes shared too). */
    mach_vm_offset_t whole;
    next_anywhere = (uintptr_t)reserved;
    CHECK(remap(&map, &whole, 2 * ps, (uintptr_t)src) == KERN_SUCCESS);
    CHECK(whole + 2 * ps == (uintptr_t)src);
    CHECK(last_inserted->size == 2 * ps);
    CHECK(((char*)whole)[0] == 'a' && ((char*)whole)[ps] == 'b');

    /* Remapping the first page of that region again maps one page of the same object;
       the first remap, which only touches the source, does not overlap it. */
    mach_vm_offset_t first;
    CHECK(remap(&map, &first, ps, (uintptr_t)src) == KERN_SUCCESS);
    CHECK(first != 0 && first != (uintptr_t)src && first != whole);
    CHECK(last_inserted->address == first && last_inserted->size == ps && last_inserted->page_offset == 0);
    CHECK(((char*)first)[0] == 'a' && ((char*)first)[ps - 1] == 'a');

    /* Writes are visible both ways, and through the first remap. */
    ((char*)first)[1] = 'x';
    CHECK(src[1] == 'x' && ((char*)whole)[1] == 'x');
    src[2] = 'y';
    CHECK(((char*)first)[2] == 'y');

    puts("PASS: a shared remap of the first page of a shared region maps one page of the same object");

    /* Remap the second page of the old memfd next to a fresh anonymous page. */
    char* grown = mmap(NULL, 2 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(grown != MAP_FAILED);
    memset(grown + ps, 'c', ps);
    vm_prot_t cur = VM_PROT_NONE, max = VM_PROT_NONE;
    mach_vm_offset_t fixed = (uintptr_t)grown;
    CHECK(remap_external(&map, &fixed, ps, 0, VM_FLAGS_OVERWRITE,
        &map, (uintptr_t)src + ps, &cur, &max, VM_INHERIT_DEFAULT) == KERN_SUCCESS);
    CHECK(fixed == (uintptr_t)grown);
    CHECK(mprotect(grown, ps, PROT_READ) == 0);

    mach_vm_offset_t alias;
    CHECK(remap(&map, &alias, 2 * ps, (uintptr_t)grown) == KERN_SUCCESS);
    volatile char* alias_bytes = (volatile char*)alias;
    volatile char* grown_bytes = grown;
    CHECK(alias_bytes[0] == 'b' && alias_bytes[ps] == 'c');
    src[ps] = 'd';
    alias_bytes[ps] = 'e';
    CHECK(grown_bytes[0] == 'd' && alias_bytes[0] == 'd' && grown_bytes[ps] == 'e');
    grown_bytes[ps] = 'f';
    CHECK(alias_bytes[ps] == 'f');
    dtape_memory_region_info_t region;
    CHECK(hook_region_info(NULL, alias, &region) && region.protection == VM_PROT_READ);
    CHECK(hook_region_info(NULL, alias + ps, &region) && region.protection == (VM_PROT_READ | VM_PROT_WRITE));
    puts("PASS: growing a shared range preserves both objects, the nonzero file offset, and page protections");

    size_t entries_before_failure = map.shared_entries.count;
    fail_second_piece = true;
    mach_vm_offset_t failed;
    CHECK(remap(&map, &failed, 2 * ps, (uintptr_t)grown) == KERN_FAILURE);
    fail_second_piece = false;
    CHECK(failed == 0 && remap_reservation != 0 && map.shared_entries.count == entries_before_failure);
    CHECK(!hook_region_info(NULL, remap_reservation, &region));
    CHECK(!hook_region_info(NULL, remap_reservation + ps, &region));
    CHECK(grown_bytes[0] == 'd' && grown_bytes[ps] == 'f');
    puts("PASS: an anywhere remap removes the destination after partial placement fails");

    const uint64_t alignment_mask = 16 * ps - 1;
    char* alignment_control = mmap(NULL, 2 * ps, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(alignment_control != MAP_FAILED);
    next_anywhere = (uintptr_t)alignment_control;
    if (!(next_anywhere & alignment_mask))
        next_anywhere += ps;
    mach_vm_offset_t aligned = 0;
    CHECK(remap_external(&map, &aligned, ps, alignment_mask, VM_FLAGS_ANYWHERE,
        &map, (uintptr_t)src, &cur, &max, VM_INHERIT_DEFAULT) == KERN_SUCCESS);
    next_anywhere = 0;
    CHECK(aligned != 0 && !(aligned & alignment_mask));
    ((char*)aligned)[3] = 'z';
    CHECK(src[3] == 'z' && ((char*)whole)[3] == 'z');
    CHECK(munmap((void*)aligned, ps) == 0);
    CHECK(munmap(alignment_control, 2 * ps) == 0);
    puts("PASS: an aligned one-page remap shares the original object");

    CHECK(munmap(grown + ps, ps) == 0);
    mach_vm_offset_t unchanged = alias;
    CHECK(remap_external(&map, &unchanged, 2 * ps, 0, VM_FLAGS_OVERWRITE,
        &map, (uintptr_t)grown, &cur, &max, VM_INHERIT_DEFAULT) == KERN_INVALID_ADDRESS);
    CHECK(unchanged == alias && alias_bytes[0] == 'd' && alias_bytes[ps] == 'f');
    puts("PASS: a hole in the source leaves a fixed destination intact");

    CHECK(munmap((void*)alias, 2 * ps) == 0);
    CHECK(munmap(grown, ps) == 0);
    CHECK(munmap((void*)first, ps) == 0);
    CHECK(munmap(reserved, 4 * ps) == 0);
    for (size_t i = 0; i < map.shared_entries.count; ++i)
        dtape_map_shared_entry_destroy(map.shared_entries.entries[i]);
    return 0;
}
C
${CC:-cc} -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Wno-type-limits -O2 "$work/harness.c" -o "$work/harness"
"$work/harness"
