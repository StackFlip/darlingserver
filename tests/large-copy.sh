#!/usr/bin/env bash
# Build the real mach_vm_copy() from duct-tape/src/memory.c, with duct-tape/src/large-copy.h, on the host and check
# that programs which copy the same large content share its memory without seeing each other's changes.
# Usage: tests/large-copy.sh
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# from the first helper of mach_vm_copy() to its closing brace
awk '/^#define DTAPE_VM_COPY_CHUNK/ { grab = 1 } grab { print } grab && /^mach_vm_copy\($/ { last = 1 } last && /^}$/ { exit }' \
    "$root/duct-tape/src/memory.c" >"$work/functions.h"
grep -q '^mach_vm_copy($' "$work/functions.h" || { echo "mach_vm_copy not found in duct-tape/src/memory.c" >&2; exit 2; }
cat >"$work/test.c" <<'C'
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL: %s (line %d, errno %d)\n", #c, __LINE__, errno); exit(1); } } while (0)
#define KERN_SUCCESS 0
#define KERN_INVALID_ADDRESS 1
#define KERN_INVALID_ARGUMENT 4
#define VM_MAP_NULL ((vm_map_t)0)
#define FALSE 0
#define assertf(...)
typedef int kern_return_t;
typedef uint64_t vm_size_t, vm_map_size_t, vm_map_offset_t, vm_map_address_t, mach_vm_address_t, mach_vm_size_t;
typedef struct { uint64_t size; }* vm_map_copy_t;
enum { dtape_memory_flag_fixed = 1, dtape_memory_flag_overwrite = 2, dtape_memory_flag_private = 8 };
enum { dtape_memory_protection_read = 1, dtape_memory_protection_write = 2 };
typedef struct { uintptr_t start_address; uint64_t page_count; int protection; bool shared; uint64_t inode; } dtape_memory_region_info_t;
struct dtape_task { void* context; };
typedef struct { struct dtape_task* dtape_task; }* vm_map_t;
static struct dtape_task task;
static __typeof__(*(vm_map_t)0) user_store = { &task }, other_store = { &task }, kernel_store;
static vm_map_t user = &user_store, other = &other_store, kernel_map = &kernel_store;
static vm_map_t current_map(void) { return user; }
static bool refuse_files;
static int files;
static __thread uint64_t unreadable;
static uintptr_t map_file(void* c, int fd, size_t count, int prot, uintptr_t hint, size_t offset, int flags) {
    (void)c;
    CHECK(flags == (dtape_memory_flag_fixed | dtape_memory_flag_overwrite | dtape_memory_flag_private));
    if (refuse_files) return 0;
    void* p = mmap((void*)hint, count * 4096, prot, MAP_PRIVATE | MAP_FIXED, fd, offset * 4096);
    CHECK((uintptr_t)p == hint);
    /* what a program could try with the descriptor it gets */
    CHECK(mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED);
    CHECK(pwrite(fd, "x", 1, 0) < 0 && ftruncate(fd, 0) < 0);
    char path[64]; snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    int again = open(path, O_RDWR);
    CHECK(again < 0 || mmap(NULL, 4096, PROT_WRITE, MAP_SHARED, again, 0) == MAP_FAILED);
    if (again >= 0) close(again);
    __atomic_add_fetch(&files, 1, __ATOMIC_RELAXED);
    return (uintptr_t)p;
}
static bool region_info(void* c, uintptr_t address, dtape_memory_region_info_t* r) {
    (void)c;
    FILE* f = fopen("/proc/self/maps", "r"); char line[512], prot[8]; unsigned long a, b, i; bool found = false;
    while (!found && fgets(line, sizeof(line), f)) if (sscanf(line, "%lx-%lx %7s %*s %*s %lu", &a, &b, prot, &i) == 4 && address >= a && address < b) {
        *r = (dtape_memory_region_info_t){ a, (b - a) / 4096, (prot[0] == 'r') | (prot[1] == 'w') << 1 | (prot[2] == 'x') << 2, prot[3] == 's', i }; found = true; }
    fclose(f); return found;
}
static const struct { __typeof__(&map_file) task_map_file; __typeof__(&region_info) task_get_memory_region_info; } hooks = { map_file, region_info }, *dtape_hooks = &hooks;
static int copyinmap(vm_map_t m, uint64_t from, void* to, uint64_t n) { (void)m; if (unreadable >= from && unreadable < from + n) return KERN_INVALID_ADDRESS; memcpy(to, (void*)from, n); return 0; }
static int copyoutmap(vm_map_t m, void* from, uint64_t to, uint64_t n) { (void)m; memcpy((void*)to, from, n); return 0; }
/* more than 16 MB takes another way, which this test does not use */
static int vm_map_copyin(vm_map_t m, uint64_t a, uint64_t n, int d, vm_map_copy_t* c) { (void)m; (void)a; (void)n; (void)d; (void)c; abort(); }
static int vm_map_copy_overwrite(vm_map_t m, uint64_t a, vm_map_copy_t c, uint64_t n, int i) { (void)m; (void)a; (void)n; (void)c; (void)i; abort(); }
static void vm_map_copy_discard(vm_map_copy_t c) { (void)c; }
#include "functions.h"

#define MB (1ull << 20)
static int descriptors(void) { int n = 0; DIR* d = opendir("/proc/self/fd"); while (readdir(d)) ++n; closedir(d); return n; }
static uint64_t inode(void* p) { dtape_memory_region_info_t r; CHECK(region_info(NULL, (uintptr_t)p, &r)); return r.inode; }
/* What a program does: allocate and copy. The allocation has a gap on both sides, so that Linux does not join two. */
static char* room(uint64_t size, int flags) {
    char* p = mmap(NULL, size + 8192, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); CHECK(p != MAP_FAILED);
    CHECK(mmap(p + 4096, size, PROT_READ | PROT_WRITE, flags | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == p + 4096); return p + 4096;
}
static char* copy_of(char* from, uint64_t size) {
    char* to = room(size, MAP_PRIVATE);
    CHECK(mach_vm_copy(user, (uintptr_t)from, size, (uintptr_t)to) == KERN_SUCCESS); CHECK(!memcmp(to, from, size)); return to;
}
static void drop(char* p, uint64_t size) { CHECK(munmap(p - 4096, size + 8192) == 0); }
static void* worker(void* seed) {
    unsigned s = (uintptr_t)seed; char* mine = room(2 * MB, MAP_PRIVATE);
    for (int i = 0; i < 80; ++i) { memset(mine, rand_r(&s) % 7 + 1, 2 * MB); uint64_t n = MB + (rand_r(&s) % 3) * 4096; char* p = copy_of(mine, n); p[5] = 99; CHECK(mine[5] != 99); drop(p, n); }
    drop(mine, 2 * MB); return NULL;
}
int main(void) {
    const uint64_t size = 4 * MB + 3 * 4096;
    char* source = room(9 * MB, MAP_PRIVATE);
    for (uint64_t i = 0; i < 9 * MB; ++i) source[i] = i * 31 >> 7;
    int before = descriptors();

    /* content that comes once is copied; from the second time on it is one file */
    char* first = copy_of(source, size); CHECK(inode(first) == 0 && files == 0 && descriptors() == before);
    char* a = copy_of(source, size); char* b = copy_of(source, size);
    CHECK(files == 2 && inode(a) != 0 && inode(a) == inode(b));

    /* each program's changes are its own */
    a[0] ^= 1; a[size - 1] ^= 1; CHECK(b[0] == source[0] && b[size - 1] == source[size - 1]);
    char* c = copy_of(source, size); CHECK(inode(c) == inode(b)); drop(c, size);
    /* also when the copy is made from a changed copy */
    c = copy_of(a, size); CHECK(c[0] == a[0] && c[0] != b[0]); drop(c, size);

    /* the same start with another end is other content */
    source[size - 1] ^= 1; c = copy_of(source, size); CHECK(inode(c) != inode(b)); drop(c, size);
    source[size - 1] ^= 1; c = copy_of(source, size); CHECK(inode(c) == inode(b)); drop(c, size);
    c = copy_of(source, size - 4096); CHECK(inode(c) != inode(b)); drop(c, size - 4096);

    /* only plain memory of the program that asks is replaced, and only whole pages of it */
    files = 0;
    char* shared = room(size, MAP_SHARED); CHECK(!mach_vm_copy(user, (uintptr_t)source, size, (uintptr_t)shared)); CHECK(!memcmp(shared, source, size));
    char* two = room(size, MAP_PRIVATE); CHECK(!mprotect(two, 4096, PROT_READ | PROT_WRITE | PROT_EXEC)); CHECK(!mach_vm_copy(user, (uintptr_t)source, size, (uintptr_t)two)); CHECK(!memcmp(two, source, size));
    char* odd = room(size + 4096, MAP_PRIVATE); CHECK(!mach_vm_copy(user, (uintptr_t)source, size, (uintptr_t)odd + 8)); CHECK(!memcmp(odd + 8, source, size) && odd[7] == 0);
    CHECK(!mach_vm_copy(user, (uintptr_t)source, size - 8, (uintptr_t)odd));
    CHECK(!mach_vm_copy(other, (uintptr_t)source, size, (uintptr_t)odd)); CHECK(inode(odd) == 0);
    /* a part of a larger range is replaced, and what is around it stays */
    char* wide = room(9 * MB, MAP_PRIVATE); memset(wide, 7, 9 * MB); CHECK(files == 0);
    CHECK(!mach_vm_copy(user, (uintptr_t)source, size, (uintptr_t)wide + MB)); CHECK(files == 1 && !memcmp(wide + MB, source, size) && wide[MB - 1] == 7 && wide[MB + size] == 7);
    /* overlapping memory */
    memcpy(wide, source, size); CHECK(!mach_vm_copy(user, (uintptr_t)wide, size, (uintptr_t)wide + 8192)); CHECK(!memcmp(wide + 8192, source, size));

    /* small and very large copies are copied, and so is one whose file can't be mapped */
    files = 0;
    for (int i = 0; i < 3; ++i) { drop(copy_of(source, MB - 4096), MB - 4096); drop(copy_of(source, 8 * MB + 4096), 8 * MB + 4096); }
    refuse_files = true; drop(copy_of(source, size), size); refuse_files = false; CHECK(files == 0);

    /* what is kept is limited: 4 files and 16 MB, and the oldest goes first */
    for (int i = 0; i < 6; ++i) { source[7]++; for (int n = 0; n < 2; ++n) drop(copy_of(source, 8 * MB), 8 * MB); }
    uint64_t kept = 0; int count = 0;
    for (int i = 0; i < DTAPE_LARGE_COPY_KEPT; ++i) if (dtape_large_copies[i]) { ++count; kept += dtape_large_copies[i]->size; CHECK(dtape_large_copies[i]->refs == 1); }
    CHECK(kept == 16 * MB && count == 2 && descriptors() == before + count);
    CHECK(!memcmp(b, first, size));

    /* memory that can't be read leaves nothing behind and does not change the destination */
    memset(odd, 3, size); unreadable = (uintptr_t)source + 10; CHECK(mach_vm_copy(user, (uintptr_t)source, size, (uintptr_t)odd) == KERN_INVALID_ADDRESS); CHECK(odd[0] == 3);
    unreadable = (uintptr_t)source + size - 10; CHECK(mach_vm_copy(user, (uintptr_t)source, size, (uintptr_t)odd) == KERN_INVALID_ADDRESS); unreadable = 0;
    CHECK(descriptors() == before + count);

    /* many threads at once */
    pthread_t t[8];
    for (uintptr_t i = 0; i < 8; ++i) pthread_create(&t[i], NULL, worker, (void*)(i + 1));
    for (int i = 0; i < 8; ++i) pthread_join(t[i], NULL);
    CHECK(descriptors() <= before + 4);
    for (int i = 0; i < DTAPE_LARGE_COPY_KEPT; ++i) if (dtape_large_copies[i]) CHECK(dtape_large_copies[i]->refs == 1);
    puts("large-copy: ok");
    return 0;
}
C
check() {
    "${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror -Wno-unused-parameter -g -O1 -fsanitize="$1" -I "$root/duct-tape/src" \
        -I "$work" -pthread -o "$work/test-$1" "$work/test.c"
    "$work/test-$1"
}
check address,undefined & address=$!
check thread
wait "$address"
