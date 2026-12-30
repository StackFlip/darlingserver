#include <darlingserver/duct-tape/stubs.h>
#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/memory.h>
#include <darlingserver/duct-tape/locks.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/hooks.internal.h>
#include <darlingserver/duct-tape/thread.h>
#include <darlingserver/duct-tape/log.h>

#include <kern/zalloc.h>
#include <kern/kalloc.h>
#include <vm/vm_kern.h>

#include <stdlib.h>
#include <sys/errno.h>

#include <mach_debug/mach_debug.h>
#include <kern/ipc_kobject.h>
#include <ipc/ipc_entry.h>
#include <ipc/ipc_notify.h>
#include <ipc/ipc_object.h>
#include <ipc/ipc_port.h>
#include <ipc/ipc_right.h>
#include <ipc/ipc_space.h>
#include <mach/mach_port.h>
#include <mach/memory_object_types.h>

struct zone_free_node {
	struct zone_free_node* next;
};

struct zone {
	const char* name;
	vm_size_t size;
	volatile int lock;
	struct zone_free_node* free_head;
	size_t free_count;
};

// stub
struct kalloc_heap KHEAP_DEFAULT[1];
struct kalloc_heap KHEAP_TEMP[1];
// stub
struct kalloc_heap KHEAP_DATA_BUFFERS[1];

// stub
vm_size_t kalloc_max_prerounded = 0;

void* calloc(size_t count, size_t size);
void* realloc(void* ptr, size_t size);
void* aligned_alloc(size_t alignment, size_t size);

void* mmap(void* addr, size_t length, int prot, int flags, int fd, long int offset);
int munmap(void* addr, size_t length);
int mprotect(void* addr, size_t length, int prot);
long sysconf(int name);

int memfd_create(const char *name, unsigned int flags);

int close(int fd);
int ftruncate(int fd, off_t length);
int open(const char* path, int flags, ...);
int fcntl(int fd, int cmd, ...);

#define DTAPE_O_RDONLY 0
#define DTAPE_O_RDWR 2
#define DTAPE_O_CLOEXEC 02000000
#define DTAPE_F_DUPFD_CLOEXEC 1030

#define MAP_ANONYMOUS 0x20
#define MAP_SHARED 0x01
#define MAP_PRIVATE 0x02

#define PROT_NONE 0x0
#define PROT_READ 0x1
#define PROT_WRITE 0x2
#define PROT_EXEC 0x4

#define MAP_FAILED ((void*)-1)

#define _SC_PAGESIZE 30

#define MFD_CLOEXEC 0x1

// Descriptors whose memfd is mapped by tasks, looked up by the identity the host reports for such a mapping.
// This lets memory that is already a mapping of such an object (in this task or in a task it was forked from) be
// remapped, or get a named entry, as the same object instead of a snapshot of it.
// A descriptor leaves the tree when its last reference is dropped, under the same lock as lookups.
static dtape_mutex_t dtape_descriptor_identity_lock;

// the fewest shared entries a map has before an insert checks all of them
#define DTAPE_SHARED_ENTRY_SWEEP_MIN 64

static int dtape_map_shared_descriptor_compare(dtape_map_shared_descriptor_t* first, dtape_map_shared_descriptor_t* second) {
	if (first->device != second->device) {
		return first->device < second->device ? -1 : 1;
	}
	if (first->inode != second->inode) {
		return first->inode < second->inode ? -1 : 1;
	}
	return 0;
};

RB_HEAD(dtape_map_shared_descriptor_head, dtape_map_shared_descriptor);
static struct dtape_map_shared_descriptor_head dtape_descriptors_by_identity;
RB_PROTOTYPE_SC(static, dtape_map_shared_descriptor_head, dtape_map_shared_descriptor, identity_link, dtape_map_shared_descriptor_compare);
RB_GENERATE(dtape_map_shared_descriptor_head, dtape_map_shared_descriptor, identity_link, dtape_map_shared_descriptor_compare);

void dtape_memory_init(void) {
	RB_INIT(&dtape_descriptors_by_identity);
	dtape_mutex_init(&dtape_descriptor_identity_lock);
};

static uint64_t dtape_byte_count_to_page_count_round_up(uint64_t byte_count) {
	return (byte_count + (sysconf(_SC_PAGESIZE) - 1)) / sysconf(_SC_PAGESIZE);
};

static uint64_t dtape_byte_count_to_page_count_round_down(uint64_t byte_count) {
	return byte_count / sysconf(_SC_PAGESIZE);
};

static int dtape_map_shared_entry_compare(dtape_map_shared_entry_t* first, dtape_map_shared_entry_t* second) {
	if (first->address < second->address) {
		return -1;
	} else if (first->address > second->address) {
		return 1;
	} else {
		return 0;
	}
};

RB_PROTOTYPE_SC(static, dtape_map_shared_entry_head, dtape_map_shared_entry, link, dtape_map_shared_entry_compare);
RB_GENERATE(dtape_map_shared_entry_head, dtape_map_shared_entry, link, dtape_map_shared_entry_compare);

vm_map_t dtape_vm_map_create(struct dtape_task* task) {
	vm_map_t map = malloc(sizeof(struct _vm_map));
	if (!map) {
		return map;
	}

	os_ref_init(&map->map_refcnt, NULL);

	map->max_offset = MACH_VM_MAX_ADDRESS;
	map->dtape_page_shift = __builtin_ctzl(sysconf(_SC_PAGESIZE));

	map->dtape_task = task;

	RB_INIT(&map->shared_entries);
	dtape_mutex_init(&map->shared_entry_lock);
	map->shared_entry_serial = 0;
	map->shared_entry_count = 0;
	map->shared_entry_sweep_at = DTAPE_SHARED_ENTRY_SWEEP_MIN;
 dtape_mutex_init(&map->named_vm_lock);
 map->named_mappings = NULL;
	map->backing_cache = NULL;
	map->backing_cache_count = 0;
	map->backing_cache_prune_watermark = 256;

	return map;
};

// the device of a region's object, in the form of dtape_hooks->fd_identity
static uint64_t dtape_region_device(const dtape_memory_region_info_t* region) {
	return ((uint64_t)region->dev_major << 32) | region->dev_minor;
};

static dtape_map_shared_descriptor_t* dtape_map_shared_descriptor_create(int memfd, uint64_t size) {
	dtape_map_shared_descriptor_t* desc = malloc(sizeof(dtape_map_shared_descriptor_t));
	if (!desc) {
		return NULL;
	}

	os_ref_init(&desc->refcount, NULL);

	desc->memfd = memfd;
	desc->size = size;
	desc->identified = false;

	if (dtape_hooks->fd_identity && dtape_hooks->fd_identity(memfd, &desc->device, &desc->inode)) {
		dtape_mutex_lock(&dtape_descriptor_identity_lock);
		desc->identified = RB_INSERT(dtape_map_shared_descriptor_head, &dtape_descriptors_by_identity, desc) == NULL;
		dtape_mutex_unlock(&dtape_descriptor_identity_lock);
	}

	return desc;
};

// returns a retained descriptor for the memfd with the given identity, or NULL
static dtape_map_shared_descriptor_t* dtape_map_shared_descriptor_find(uint64_t device, uint64_t inode) {
	dtape_map_shared_descriptor_t key;
	dtape_map_shared_descriptor_t* found;

	if (inode == 0) {
		return NULL;
	}

	key.device = device;
	key.inode = inode;

	dtape_mutex_lock(&dtape_descriptor_identity_lock);
	found = RB_FIND(dtape_map_shared_descriptor_head, &dtape_descriptors_by_identity, &key);
	if (found) {
		os_ref_retain(&found->refcount);
	}
	dtape_mutex_unlock(&dtape_descriptor_identity_lock);

	return found;
};

static void dtape_map_shared_descriptor_retain(dtape_map_shared_descriptor_t* desc) {
	os_ref_retain(&desc->refcount);
};

static void dtape_map_shared_descriptor_release(dtape_map_shared_descriptor_t* desc) {
	// dropping the last reference and leaving the identity tree are one step for lookups
	dtape_mutex_lock(&dtape_descriptor_identity_lock);
	if (os_ref_release(&desc->refcount) != 0) {
		dtape_mutex_unlock(&dtape_descriptor_identity_lock);
		return;
	}
	if (desc->identified) {
		RB_REMOVE(dtape_map_shared_descriptor_head, &dtape_descriptors_by_identity, desc);
	}
	dtape_mutex_unlock(&dtape_descriptor_identity_lock);

	close(desc->memfd);
	free(desc);
};

static dtape_map_shared_entry_t* dtape_map_shared_entry_create(uint64_t address, uint64_t size, uint64_t page_offset, dtape_map_shared_descriptor_t* descriptor) {
	dtape_map_shared_entry_t* shared_entry = malloc(sizeof(dtape_map_shared_entry_t));
	if (!shared_entry) {
		return NULL;
	}

	shared_entry->address = address;
	shared_entry->size = size;
	shared_entry->page_offset = page_offset;
	shared_entry->descriptor = descriptor;

	dtape_map_shared_descriptor_retain(descriptor);

	return shared_entry;
};

static void dtape_map_shared_entry_destroy(dtape_map_shared_entry_t* shared_entry) {
	dtape_map_shared_descriptor_release(shared_entry->descriptor);
	free(shared_entry);
};

static void dtape_map_insert_shared_entry_locked(dtape_map_t* map, dtape_map_shared_entry_t* shared_entry);

static void dtape_map_unregister_shared_memory(vm_map_t map, uint64_t address, uint64_t size) {
	const uint64_t page_size = sysconf(_SC_PAGESIZE);
	const uint64_t end = address + size;
	dtape_map_shared_entry_t* entry;
	dtape_map_shared_entry_t* next;

	dtape_mutex_lock(&map->shared_entry_lock);
	RB_FOREACH_SAFE(entry, dtape_map_shared_entry_head, &map->shared_entries, next) {
		const uint64_t entry_end = entry->address + entry->size;
		if (entry_end <= address || entry->address >= end)
			continue;

		if (address <= entry->address && end >= entry_end) {
			RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, entry);
			--map->shared_entry_count;
			dtape_map_shared_entry_destroy(entry);
			continue;
		}

		if (address <= entry->address) {
			const uint64_t removed = end - entry->address;
			RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, entry);
			entry->address = end;
			entry->size -= removed;
			entry->page_offset += removed / page_size;
			RB_INSERT(dtape_map_shared_entry_head, &map->shared_entries, entry);
			continue;
		}

		if (end >= entry_end) {
			entry->size = address - entry->address;
			continue;
		}

		// The removed range is in the middle. If the second tree node cannot be
		// allocated, discard the registration rather than leave a stale range.
		dtape_map_shared_entry_t* right = dtape_map_shared_entry_create(end,
			entry_end - end,
			entry->page_offset + (end - entry->address) / page_size,
			entry->descriptor);
		if (!right) {
			RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, entry);
			--map->shared_entry_count;
			dtape_map_shared_entry_destroy(entry);
			continue;
		}
		entry->size = address - entry->address;
		dtape_map_insert_shared_entry_locked(map, right);
	}
	dtape_mutex_unlock(&map->shared_entry_lock);
}

// Whether every byte in the entry is still mapped from the expected object
// offset. This guards against replacement paths that did not send an explicit
// unregister notification.
static bool dtape_map_shared_object_mapped(dtape_map_t* map, uint64_t address, uint64_t size,
		uint64_t page_offset, dtape_map_shared_descriptor_t* descriptor) {
	const uint64_t end = address + size;
	dtape_memory_region_info_t region_info;
	uint64_t expected_offset = page_offset * sysconf(_SC_PAGESIZE);

	if (!descriptor->identified) {
		return true;
	}

	while (address < end) {
		uint64_t region_end;

		if (!dtape_hooks->task_get_memory_region_info(map->dtape_task->context, address, &region_info))
			return false;

		// a shared mapping whose object the region lookup could not identify: don't guess
		if (region_info.shared && region_info.inode == 0)
			return true;

		region_end = region_info.start_address + region_info.page_count * sysconf(_SC_PAGESIZE);
		if (region_info.start_address > address || region_end <= address ||
				!region_info.shared || dtape_region_device(&region_info) != descriptor->device ||
				region_info.inode != descriptor->inode ||
				region_info.map_offset + (address - region_info.start_address) != expected_offset)
			return false;

		uint64_t next = region_end < end ? region_end : end;
		expected_offset += next - address;
		address = next;
	}

	return true;
};

/**
 * Drops the shared entries that overlap the given range and whose object the task no longer maps anywhere in the entry's range.
 *
 * The server is not told when a task unmaps a shared entry (or maps something else over it), so such an entry would
 * otherwise keep its object (and the memfd behind it) until the task dies, and a later remap or memory entry of new memory
 * at the same address would share the old object instead of the task's memory.
 */
static void dtape_map_sweep_shared_entries(dtape_map_t* map, uint64_t address, uint64_t size) {
	typedef struct {
		uint64_t address;
		uint64_t size;
		uint64_t serial;
		uint64_t page_offset;
		dtape_map_shared_descriptor_t* descriptor;
		bool mapped;
	} candidate_t;
	const uint64_t end = (size > UINT64_MAX - address) ? UINT64_MAX : address + size;
	dtape_map_shared_entry_t* entry;
	candidate_t* candidates;
	size_t count = 0;

	// the task's memory is looked up without holding the lock (a lookup may block), so note the entries first...
	dtape_mutex_lock(&map->shared_entry_lock);
	if (map->shared_entry_count == 0) {
		dtape_mutex_unlock(&map->shared_entry_lock);
		return;
	}
	candidates = malloc(map->shared_entry_count * sizeof(*candidates));
	if (!candidates) {
		dtape_mutex_unlock(&map->shared_entry_lock);
		return;
	}
	RB_FOREACH(entry, dtape_map_shared_entry_head, &map->shared_entries) {
		if (count == map->shared_entry_count) {
			break;
		}
		if (entry->address + entry->size <= address || entry->address >= end) {
			continue;
		}
		candidates[count++] = (candidate_t) { entry->address, entry->size, entry->serial,
			entry->page_offset, entry->descriptor, true };
		dtape_map_shared_descriptor_retain(entry->descriptor);
	}
	dtape_mutex_unlock(&map->shared_entry_lock);

	for (size_t i = 0; i < count; ++i) {
		candidates[i].mapped = dtape_map_shared_object_mapped(map, candidates[i].address,
			candidates[i].size, candidates[i].page_offset, candidates[i].descriptor);
	}

	// ...and drop the unmapped ones that are still there
	dtape_mutex_lock(&map->shared_entry_lock);
	for (size_t i = 0; i < count; ++i) {
		dtape_map_shared_entry_t key;

		if (candidates[i].mapped) {
			continue;
		}
		key.address = candidates[i].address;
		entry = RB_FIND(dtape_map_shared_entry_head, &map->shared_entries, &key);
		if (entry && entry->serial == candidates[i].serial) {
			RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, entry);
			--map->shared_entry_count;
			dtape_map_shared_entry_destroy(entry);
		}
	}
	dtape_mutex_unlock(&map->shared_entry_lock);

	for (size_t i = 0; i < count; ++i) {
		dtape_map_shared_descriptor_release(candidates[i].descriptor);
	}
	free(candidates);
};

static void dtape_map_insert_shared_entry_locked(dtape_map_t* map, dtape_map_shared_entry_t* shared_entry) {
	dtape_map_shared_entry_t* replaced;

	shared_entry->serial = map->shared_entry_serial++;
	replaced = RB_INSERT(dtape_map_shared_entry_head, &map->shared_entries, shared_entry);
	if (replaced) {
		// the task mapped the new entry's object over the one that was mapped at this address
		RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, replaced);
		dtape_map_shared_entry_destroy(replaced);
		RB_INSERT(dtape_map_shared_entry_head, &map->shared_entries, shared_entry);
	} else {
		++map->shared_entry_count;
	}
};

static void dtape_map_insert_shared_entry(dtape_map_t* map, dtape_map_shared_entry_t* shared_entry) {
	bool sweep;

	dtape_mutex_lock(&map->shared_entry_lock);
	dtape_map_insert_shared_entry_locked(map, shared_entry);
	sweep = map->shared_entry_count >= map->shared_entry_sweep_at;
	dtape_mutex_unlock(&map->shared_entry_lock);

	if (sweep) {
		// Each time the count doubles, every entry is checked, so the entries the task no longer maps are dropped
		// with an amount of work proportional to the number of inserts.
		dtape_map_sweep_shared_entries(map, 0, UINT64_MAX);

		dtape_mutex_lock(&map->shared_entry_lock);
		map->shared_entry_sweep_at = map->shared_entry_count * 2;
		if (map->shared_entry_sweep_at < DTAPE_SHARED_ENTRY_SWEEP_MIN) {
			map->shared_entry_sweep_at = DTAPE_SHARED_ENTRY_SWEEP_MIN;
		}
		dtape_mutex_unlock(&map->shared_entry_lock);
	}
};

bool dtape_vm_map_inherit_shared_entries(vm_map_t map, vm_map_t parent_map) {
	dtape_map_shared_entry_t* parent_entry;
	bool success = true;

	if (!parent_map) {
		return true;
	}
	// Do not copy registrations invalidated by an unreported host replacement.
	dtape_map_sweep_shared_entries(parent_map, 0, UINT64_MAX);

	dtape_mutex_lock(&parent_map->shared_entry_lock);
	RB_FOREACH(parent_entry, dtape_map_shared_entry_head, &parent_map->shared_entries) {
		dtape_map_shared_entry_t* entry = dtape_map_shared_entry_create(parent_entry->address,
			parent_entry->size, parent_entry->page_offset, parent_entry->descriptor);
		if (!entry) {
			success = false;
			break;
		}
		dtape_map_insert_shared_entry_locked(map, entry);
	}
	dtape_mutex_unlock(&parent_map->shared_entry_lock);

	return success;
};

int dtape_task_register_shared_memory(dtape_task_t* task, int fd, uint64_t address, uint64_t size) {
	const uint64_t page_size = sysconf(_SC_PAGESIZE);
	dtape_map_shared_descriptor_t* descriptor;
	dtape_map_shared_entry_t* entry;

	if (fd < 0) {
		return EBADF;
	}
	if (size == 0 || (address & (page_size - 1)) != 0 ||
		(size & (page_size - 1)) != 0 || address + size < address) {
		close(fd);
		return EINVAL;
	}

	descriptor = dtape_map_shared_descriptor_create(fd, size);
	if (!descriptor) {
		close(fd);
		return ENOMEM;
	}
	entry = dtape_map_shared_entry_create(address, size, 0, descriptor);
	if (!entry) {
		dtape_map_shared_descriptor_release(descriptor);
		return ENOMEM;
	}

	dtape_map_insert_shared_entry(task->xnu_task.map, entry);
	dtape_map_shared_descriptor_release(descriptor);
	return 0;
};

int dtape_task_unregister_shared_memory(dtape_task_t* task, uint64_t address, uint64_t size) {
	const uint64_t page_size = sysconf(_SC_PAGESIZE);

	if (size == 0 || (address & (page_size - 1)) != 0 ||
			(size & (page_size - 1)) != 0 || address + size < address)
		return EINVAL;

	dtape_map_unregister_shared_memory(task->xnu_task.map, address, size);
	return 0;
}

void dtape_vm_map_destroy(vm_map_t map) {
 while (map->named_mappings) {
  dtape_named_mapping_t* next = map->named_mappings->next;
  free(map->named_mappings);
  map->named_mappings = next;
 }
	while (map->backing_cache) {
		dtape_backing_cache_entry_t* next = map->backing_cache->next;
		if (map->backing_cache->fd >= 0) {
			close(map->backing_cache->fd);
		}
		free(map->backing_cache);
		map->backing_cache = next;
	}
	map->backing_cache_count = 0;
	if (os_ref_release(&map->map_refcnt) != 0) {
		panic("VM map still in-use at destruction");
	}

	dtape_map_shared_entry_t* entry;
	dtape_map_shared_entry_t* tmp;

	dtape_mutex_lock(&map->shared_entry_lock);
	RB_FOREACH_SAFE(entry, dtape_map_shared_entry_head, &map->shared_entries, tmp) {
		RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, entry);
		dtape_map_shared_entry_destroy(entry);
	}
	dtape_mutex_unlock(&map->shared_entry_lock);

	free(map);
};

// A map belongs to its task and is destroyed with it, so a reference to a map must also keep the task: a call on the
// memory of another process can still be running when that process dies.
void vm_map_reference(vm_map_t map) {
	if (map == VM_MAP_NULL) {
		return;
	}
	os_ref_retain(&map->map_refcnt);
	if (map != kernel_map) {
		dtape_task_retain(map->dtape_task);
	}
};

void vm_map_deallocate(vm_map_t map) {
	// what the conversion of a dead task's port returns
	if (map == VM_MAP_NULL) {
		return;
	}
	dtape_task_t* task = map != kernel_map ? map->dtape_task : NULL;
	os_ref_release_live(&map->map_refcnt);
	if (task) {
		dtape_task_release(task);
	}
};

// TODO: zone-based allocations could be optimized to not just use malloc

static inline void dtape_zone_lock(zone_t zone) {
	while (__atomic_test_and_set(&zone->lock, __ATOMIC_ACQUIRE)) {
#if defined(__x86_64__) || defined(__i386__)
		__builtin_ia32_pause();
#endif
	}
}

static inline void dtape_zone_unlock(zone_t zone) {
	__atomic_clear(&zone->lock, __ATOMIC_RELEASE);
}

zone_t zone_create(const char* name, vm_size_t size, zone_create_flags_t flags) {
	(void)flags;
	zone_t zone = malloc(sizeof(struct zone));
	if (!zone) {
		return ZONE_NULL;
	}
	zone->name = name;
	zone->size = size;
	zone->lock = 0;
	zone->free_head = NULL;
	zone->free_count = 0;
	return zone;
};

void zdestroy(zone_t zone) {
	if (!zone) {
		return;
	}
	struct zone_free_node* node = zone->free_head;
	while (node) {
		struct zone_free_node* next = node->next;
		free(node);
		node = next;
	}
	free(zone);
};

void* zalloc(zone_or_view_t zone_or_view) {
	zone_t zone = zone_or_view.zov_zone;
#if !defined(DSERVER_ASAN) || !DSERVER_ASAN
	if (zone->size >= sizeof(struct zone_free_node) && zone->size <= 4096) {
		dtape_zone_lock(zone);
		struct zone_free_node* node = zone->free_head;
		if (node) {
			zone->free_head = node->next;
			zone->free_count--;
			dtape_zone_unlock(zone);
			return node;
		}
		dtape_zone_unlock(zone);
	}
#endif
	return malloc(zone->size);
};

void* zalloc_flags(zone_or_view_t zone_or_view, zalloc_flags_t flags) {
	void* ptr = zalloc(zone_or_view);
	if (!ptr) {
		return ptr;
	}

	if (flags & Z_ZERO) {
		memset(ptr, 0, zone_or_view.zov_zone->size);
	}

	return ptr;
};

void (zfree)(zone_or_view_t zone_or_view, void* elem) {
	if (!elem) {
		return;
	}
	zone_t zone = zone_or_view.zov_zone;
#if !defined(DSERVER_ASAN) || !DSERVER_ASAN
	if (zone->size >= sizeof(struct zone_free_node) && zone->size <= 4096) {
		dtape_zone_lock(zone);
		if (zone->free_count < 128) {
			struct zone_free_node* node = (struct zone_free_node*)elem;
			node->next = zone->free_head;
			zone->free_head = node;
			zone->free_count++;
			dtape_zone_unlock(zone);
			return;
		}
		dtape_zone_unlock(zone);
	}
#endif
	free(elem);
};

void zone_id_require(zone_id_t zone_id, vm_size_t elem_size, void* addr) {
	dtape_stub_safe();
};

void zone_require(zone_t zone, void* addr) {
	dtape_stub_safe();
};

zone_t zinit(vm_size_t size, vm_size_t max, vm_size_t alloc, const char* name) {
	return zone_create(name, size, 0);
};

void (kheap_free)(kalloc_heap_t kheap, void* addr, vm_size_t size) {
	free(addr);
};

void (kheap_free_addr)(kalloc_heap_t kheap, void* addr) {
	kheap_free(kheap, addr, 0);
};

void (kfree)(void* addr, vm_size_t size) {
	free(addr);
};

struct kalloc_result kalloc_ext(kalloc_heap_t kheap, vm_size_t req_size, zalloc_flags_t flags, vm_allocation_site_t* site) {
	if (flags & Z_ZERO) {
		return (struct kalloc_result) { .addr = calloc(1, req_size), .size = req_size };
	} else {
		return (struct kalloc_result) { .addr = malloc(req_size), .size = req_size };
	}
};

const char* zone_heap_name(zone_t zone) {
	dtape_stub_safe();
	return "";
};

const char* zone_name(zone_t zone) {
	return zone->name;
};

void* zalloc_permanent(vm_size_t size, vm_offset_t align_mask) {
	size_t power_of_2 = (sizeof(long long) * 8) - __builtin_clzll(align_mask);
	void* memory = aligned_alloc(1 << power_of_2, size);
	if (!memory) {
		return memory;
	}

	memset(memory, 0, sizeof(size));
	return memory;
};

void vm_page_free_reserve(int pages) {
	dtape_stub_safe();
};

kern_return_t kernel_memory_allocate(vm_map_t map, vm_offset_t* addrp, vm_size_t size, vm_offset_t mask, kma_flags_t flags, vm_tag_t tag) {
	void* ptr = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	if (ptr == MAP_FAILED) {
		return KERN_FAILURE;
	}

	*addrp = (vm_offset_t)ptr;
	return KERN_SUCCESS;
};

kern_return_t vm_deallocate(vm_map_t map, vm_offset_t start, vm_size_t size) {
	return munmap((void*)start, size) == 0;
};

kern_return_t vm_allocate_kernel(vm_map_t map, vm_offset_t* addr, vm_size_t size, int flags, vm_tag_t tag) {
	mach_vm_offset_t tmp = *addr;
	kern_return_t status = mach_vm_allocate_kernel(map, &tmp, size, flags, tag);
	if (status == KERN_SUCCESS) {
		*addr = tmp;
	}
	return status;
};

kern_return_t kmem_alloc(vm_map_t map, vm_offset_t* addrp, vm_size_t size, vm_tag_t tag) {
	return kernel_memory_allocate(map, addrp, size, 0, 0, tag);
};

void kmem_free(vm_map_t map, vm_offset_t addr, vm_size_t size) {
	vm_deallocate(map, addr, size);
};

kern_return_t copyoutmap(vm_map_t map, void* fromdata, vm_map_address_t toaddr, vm_size_t length) {
	if (map == kernel_map) {
		memmove((void*)toaddr, fromdata, length);
		return KERN_SUCCESS;
	} else {
		return dtape_hooks->task_write_memory(map->dtape_task->context, toaddr, fromdata, length) ? KERN_SUCCESS : KERN_FAILURE;
	}
};

kern_return_t copyinmap(vm_map_t map, vm_map_offset_t fromaddr, void* todata, vm_size_t length) {
	if (map == kernel_map) {
		memmove(todata, (const void*)fromaddr, length);
		return KERN_SUCCESS;
	} else {
		return dtape_hooks->task_read_memory(map->dtape_task->context, fromaddr, todata, length) ? KERN_SUCCESS : KERN_FAILURE;
	}
};

int (copyin)(const user_addr_t user_addr, void* kernel_addr, vm_size_t nbytes) {
	return (copyinmap(current_map(), user_addr, kernel_addr, nbytes) == KERN_SUCCESS) ? 0 : 1;
};

/* explicit destination map (see memory.h). */
int dtape_copyout_on_map(vm_map_t map, const void* kernel_addr, user_addr_t user_addr, vm_size_t nbytes) {
	// it doesn't actually modify kernel_addr
	return (copyoutmap(map, (void*)kernel_addr, user_addr, nbytes) == KERN_SUCCESS) ? 0 : 1;
};

int (copyout)(const void* kernel_addr, user_addr_t user_addr, vm_size_t nbytes) {
	return dtape_copyout_on_map(current_map(), kernel_addr, user_addr, nbytes);
};

// XNU's ARM pmap.h also defines these two as macros, but files that do not include it need the functions.
int (copyinmsg)(const user_addr_t user_addr, char* kernel_addr, mach_msg_size_t nbytes) {
	return (copyin)(user_addr, kernel_addr, nbytes);
};

int dtape_copyoutmsg_on_map(vm_map_t map, const char* kernel_addr, user_addr_t user_addr, mach_msg_size_t nbytes) {
	return dtape_copyout_on_map(map, kernel_addr, user_addr, nbytes);
};

int (copyoutmsg)(const char* kernel_addr, user_addr_t user_addr, mach_msg_size_t nbytes) {
	return dtape_copyoutmsg_on_map(current_map(), kernel_addr, user_addr, nbytes);
};

kern_return_t kmem_suballoc(vm_map_t parent, vm_offset_t* addr, vm_size_t size, boolean_t pageable, int flags, vm_map_kernel_flags_t vmk_flags, vm_tag_t tag, vm_map_t* new_map) {
	// this is enough to satisfy ipc_init
	dtape_stub();
	*new_map = parent;
	return KERN_SUCCESS;
};

boolean_t vm_kernel_map_is_kernel(vm_map_t map) {
	return map == kernel_map || map == ipc_kernel_map;
};

void vm_map_copy_discard(vm_map_copy_t copy) {
	if (copy == VM_MAP_COPY_NULL) {
		return;
	}
	free(copy);
};

kern_return_t vm_map_copyin_common(vm_map_t src_map, vm_map_address_t src_addr, vm_map_size_t len, boolean_t src_destroy, boolean_t src_volatile, vm_map_copy_t* copy_result, boolean_t use_maxprot) {
	// XNU only performs a kernel buffer copy when the data is sufficiently small;
	// however, we always perform a kernel buffer copy just to make it easier for ourselves

	// this code has been adapted from vm_map_copyin_kernel_buffer() in osfmk/vm/vm_map.c

	kern_return_t kr;

	if (len > SIZE_MAX - sizeof(struct vm_map_copy) || src_addr + len < src_addr) {
		return KERN_INVALID_ARGUMENT;
	}

	vm_map_copy_t copy = malloc(sizeof(struct vm_map_copy) + len);
	if (copy == NULL) {
		return KERN_RESOURCE_SHORTAGE;
	}

	copy->type = VM_MAP_COPY_KERNEL_BUFFER;
	copy->size = len;
	copy->offset = 0;
	copy->cpy_kdata = copy->dtape_copy_data;

	kr = copyinmap(src_map, src_addr, copy->cpy_kdata, (vm_size_t)len);
	if (kr != KERN_SUCCESS) {
		free(copy);
		return kr;
	}

	if (src_destroy) {
		vm_map_remove(src_map, vm_map_trunc_page(src_addr, VM_MAP_PAGE_MASK(src_map)), vm_map_round_page(src_addr + len, VM_MAP_PAGE_MASK(src_map)), 0);
	}

	*copy_result = copy;
	return KERN_SUCCESS;
};

static kern_return_t vm_map_copyout_kernel_buffer(vm_map_t map, vm_map_address_t* addr, vm_map_copy_t copy, vm_map_size_t copy_size, boolean_t overwrite, boolean_t consume_on_success) {
	kern_return_t kr = KERN_SUCCESS;

	if (!overwrite) {
		// we need to allocate memory for this copy

		if (map == kernel_map) {
			*addr = (uintptr_t)mmap(NULL, copy_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (*addr == (uintptr_t)MAP_FAILED) {
				return KERN_RESOURCE_SHORTAGE;
			}
		} else {
			*addr = dtape_hooks->task_allocate_pages(map->dtape_task->context, dtape_byte_count_to_page_count_round_up(copy_size), PROT_READ | PROT_WRITE, 0, 0);
			if (*addr == 0) {
				return KERN_RESOURCE_SHORTAGE;
			}
		}
	}

	if (copyoutmap(map, copy->cpy_kdata, *addr, (vm_size_t)copy_size)) {
		kr = KERN_INVALID_ADDRESS;
	}

	if (kr != KERN_SUCCESS) {
		if (!overwrite) {
			// clean up the space we allocate earlier
			vm_map_remove(map, vm_map_trunc_page(*addr, VM_MAP_PAGE_MASK(map)), vm_map_round_page((*addr + vm_map_round_page(copy_size, VM_MAP_PAGE_MASK(map))), VM_MAP_PAGE_MASK(map)), 0);
			*addr = 0;
		}
	} else {
		// copy was successful
		if (consume_on_success) {
			free(copy);
		}
	}

	return kr;
};

kern_return_t vm_map_copy_overwrite(vm_map_t dst_map, vm_map_offset_t dst_addr, vm_map_copy_t copy, vm_map_size_t copy_size, boolean_t interruptible) {
	if (copy == VM_MAP_COPY_NULL) {
		return KERN_SUCCESS;
	}

	return vm_map_copyout_kernel_buffer(dst_map, &dst_addr, copy, copy->size, TRUE, TRUE);
};

kern_return_t vm_map_copyout_size(vm_map_t dst_map, vm_map_address_t* dst_addr, vm_map_copy_t copy, vm_map_size_t copy_size) {
	if (copy == VM_MAP_COPY_NULL) {
		*dst_addr = 0;
		return KERN_SUCCESS;
	}

	if (copy->size != copy_size) {
		*dst_addr = 0;
		return KERN_FAILURE;
	}

	return vm_map_copyout_kernel_buffer(dst_map, dst_addr, copy, copy_size, FALSE, TRUE);
};

kern_return_t vm_map_copyout(vm_map_t dst_map, vm_map_address_t* dst_addr, vm_map_copy_t copy) {
	return vm_map_copyout_size(dst_map, dst_addr, copy, copy ? copy->size : 0);
};

boolean_t vm_map_copy_validate_size(vm_map_t dst_map, vm_map_copy_t copy, vm_map_size_t* size) {
	if (copy == VM_MAP_COPY_NULL) {
		return FALSE;
	}
	return *size == copy->size;
};

static bool dtape_map_files_blocked = false;

static char* dtape_append_string(char* cursor, const char* text) {
	while (*text) {
		*cursor++ = *text++;
	}
	return cursor;
};

static char* dtape_append_number(char* cursor, uint64_t value, unsigned int base) {
	char digits[32];
	int count = 0;
	do {
		digits[count++] = "0123456789abcdef"[value % base];
		value /= base;
	} while (value);
	while (count) {
		*cursor++ = digits[--count];
	}
	return cursor;
};

static int dtape_reopen_descriptor_readonly(int fd) {
	char path[64];
	char* cursor = path;

	cursor = dtape_append_string(cursor, "/proc/self/fd/");
	cursor = dtape_append_number(cursor, (uint64_t)fd, 10);
	*cursor = '\0';

	return open(path, DTAPE_O_RDONLY | DTAPE_O_CLOEXEC);
};

static int dtape_named_entry_cached_ro_fd(vm_named_entry_t entry) {
	if (!entry || entry->dtape_backing_fd < 0) {
		return -1;
	}
	int ro_fd = __atomic_load_n(&entry->dtape_ro_fd, __ATOMIC_ACQUIRE);
	if (ro_fd >= 0) {
		return ro_fd;
	}
	if (!(entry->protection & VM_PROT_WRITE) || entry->dtape_ro_sealed) {
		return entry->dtape_backing_fd;
	}
	named_entry_lock(entry);
	ro_fd = entry->dtape_ro_fd;
	if (ro_fd < 0) {
		ro_fd = dtape_reopen_descriptor_readonly(entry->dtape_backing_fd);
		if (ro_fd >= 0) {
			__atomic_store_n(&entry->dtape_ro_fd, ro_fd, __ATOMIC_RELEASE);
		}
	}
	named_entry_unlock(entry);
	return ro_fd;
}

#define XSIM_COPY_ARENA_SLOT_SIZE 65536u
#define XSIM_COPY_ARENA_SLOTS 512u
#define XSIM_COPY_ARENA_STATUS_WORDS (XSIM_COPY_ARENA_SLOTS / 64u)
#define XSIM_COPY_ARENA_BYTES ((uint64_t)XSIM_COPY_ARENA_SLOT_SIZE * (uint64_t)XSIM_COPY_ARENA_SLOTS)

typedef struct dtape_copy_arena {
	struct dtape_copy_arena* next;
	uint64_t arena_id;
	int ro_fd;
	int status_fd;
	uint64_t* status_bits;
	dtape_task_t* owner_task;
	bool owner_alive;
	uint32_t arena_refs;
	uint32_t slot_refs[XSIM_COPY_ARENA_SLOTS];
} dtape_copy_arena_t;

static volatile int dtape_copy_arena_lock_word = 0;
static dtape_copy_arena_t* dtape_copy_arenas_head = NULL;
static uint64_t dtape_copy_arena_next_id = 1;

static inline void dtape_copy_arena_lock(void) {
	while (__atomic_test_and_set(&dtape_copy_arena_lock_word, __ATOMIC_ACQUIRE)) {
#if defined(__x86_64__) || defined(__i386__)
		__builtin_ia32_pause();
#endif
	}
}

static inline void dtape_copy_arena_unlock(void) {
	__atomic_clear(&dtape_copy_arena_lock_word, __ATOMIC_RELEASE);
}

static dtape_copy_arena_t* dtape_copy_arena_find_locked(uint64_t arena_id) {
	if (arena_id == 0) {
		return NULL;
	}
	for (dtape_copy_arena_t* a = dtape_copy_arenas_head; a; a = a->next) {
		if (a->arena_id == arena_id) {
			return a;
		}
	}
	return NULL;
}

static void dtape_copy_arena_unlink_locked(dtape_copy_arena_t* target) {
	dtape_copy_arena_t** cur = &dtape_copy_arenas_head;
	while (*cur) {
		if (*cur == target) {
			*cur = target->next;
			target->next = NULL;
			return;
		}
		cur = &(*cur)->next;
	}
}

static void dtape_copy_arena_destroy_unlocked(dtape_copy_arena_t* arena) {
	if (!arena) {
		return;
	}
	if (arena->status_bits && arena->status_bits != MAP_FAILED) {
		munmap(arena->status_bits, 4096);
	}
	if (arena->status_fd >= 0) {
		close(arena->status_fd);
	}
	if (arena->ro_fd >= 0) {
		close(arena->ro_fd);
	}
	free(arena);
}

static void dtape_copy_arena_release_ref(dtape_copy_arena_t* arena) {
	if (!arena) {
		return;
	}
	dtape_copy_arena_t* to_free = NULL;
	dtape_copy_arena_lock();
	if (arena->arena_refs > 0) {
		arena->arena_refs--;
	}
	if (arena->arena_refs == 0 && !arena->owner_alive) {
		dtape_copy_arena_unlink_locked(arena);
		to_free = arena;
	}
	dtape_copy_arena_unlock();
	if (to_free) {
		dtape_copy_arena_destroy_unlocked(to_free);
	}
}

static void dtape_copy_arena_slot_release_ptr(dtape_copy_arena_t* arena, uint32_t slot_idx) {
	if (!arena || slot_idx >= XSIM_COPY_ARENA_SLOTS) {
		return;
	}
	dtape_copy_arena_t* to_free = NULL;
	dtape_copy_arena_lock();
	if (arena->slot_refs[slot_idx] > 0) {
		arena->slot_refs[slot_idx]--;
		if (arena->slot_refs[slot_idx] == 0 && arena->status_bits) {
			__atomic_fetch_and(
				&arena->status_bits[slot_idx >> 6],
				~(1ULL << (slot_idx & 63u)),
				__ATOMIC_RELEASE);
		}
		if (arena->arena_refs > 0) {
			arena->arena_refs--;
		}
		if (arena->arena_refs == 0 && !arena->owner_alive) {
			dtape_copy_arena_unlink_locked(arena);
			to_free = arena;
		}
	}
	dtape_copy_arena_unlock();
	if (to_free) {
		dtape_copy_arena_destroy_unlocked(to_free);
	}
}

void dtape_copy_arena_slot_release_by_id(uint64_t arena_id, uint32_t slot_idx) {
	if (arena_id == 0 || slot_idx >= XSIM_COPY_ARENA_SLOTS) {
		return;
	}
	dtape_copy_arena_t* to_free = NULL;
	dtape_copy_arena_lock();
	dtape_copy_arena_t* arena = dtape_copy_arena_find_locked(arena_id);
	if (arena && arena->slot_refs[slot_idx] > 0) {
		arena->slot_refs[slot_idx]--;
		if (arena->slot_refs[slot_idx] == 0 && arena->status_bits) {
			__atomic_fetch_and(
				&arena->status_bits[slot_idx >> 6],
				~(1ULL << (slot_idx & 63u)),
				__ATOMIC_RELEASE);
		}
		if (arena->arena_refs > 0) {
			arena->arena_refs--;
		}
		if (arena->arena_refs == 0 && !arena->owner_alive) {
			dtape_copy_arena_unlink_locked(arena);
			to_free = arena;
		}
	}
	dtape_copy_arena_unlock();
	if (to_free) {
		dtape_copy_arena_destroy_unlocked(to_free);
	}
}

void dtape_copy_arena_release_owner(dtape_task_t* owner_task) {
	if (!owner_task) {
		return;
	}
	dtape_copy_arena_t* free_list = NULL;
	dtape_copy_arena_lock();
	dtape_copy_arena_t** cur = &dtape_copy_arenas_head;
	while (*cur) {
		dtape_copy_arena_t* a = *cur;
		if (a->owner_alive && a->owner_task == owner_task) {
			a->owner_alive = false;
			a->owner_task = NULL;
			if (a->arena_refs > 0) {
				a->arena_refs--;
			}
			if (a->arena_refs == 0) {
				*cur = a->next;
				a->next = free_list;
				free_list = a;
				continue;
			}
		}
		cur = &(*cur)->next;
	}
	dtape_copy_arena_unlock();
	while (free_list) {
		dtape_copy_arena_t* next = free_list->next;
		free_list->next = NULL;
		dtape_copy_arena_destroy_unlocked(free_list);
		free_list = next;
	}
}

int dtape_copy_arena_register(
	dtape_task_t* owner_task,
	int backing_fd,
	uint64_t size,
	uint64_t* out_arena_id,
	int* out_status_fd)
{
	if (out_arena_id) *out_arena_id = 0;
	if (out_status_fd) *out_status_fd = -1;
	if (!owner_task || !owner_task->xnu_task.active || backing_fd < 0 ||
	    size != XSIM_COPY_ARENA_BYTES || !out_arena_id || !out_status_fd) {
		if (backing_fd >= 0) close(backing_fd);
		return -22; /* -EINVAL */
	}

	int ro_fd = dtape_reopen_descriptor_readonly(backing_fd);
	close(backing_fd);
	if (ro_fd < 0) {
		return -5;
	}

	int status_fd = memfd_create("xsim-copy-arena-status", MFD_CLOEXEC);
	if (status_fd < 0) {
		close(ro_fd);
		return -12;
	}
	if (ftruncate(status_fd, 4096) != 0) {
		close(status_fd);
		close(ro_fd);
		return -5;
	}
	void* bits_map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, status_fd, 0);
	if (bits_map == MAP_FAILED) {
		close(status_fd);
		close(ro_fd);
		return -12;
	}
	memset(bits_map, 0, 4096);
	int status_ro_fd = dtape_reopen_descriptor_readonly(status_fd);
	close(status_fd);
	if (status_ro_fd < 0) {
		munmap(bits_map, 4096);
		close(ro_fd);
		return -5;
	}

	dtape_copy_arena_t* arena = calloc(1, sizeof(*arena));
	if (!arena) {
		close(status_ro_fd);
		munmap(bits_map, 4096);
		close(ro_fd);
		return -12;
	}
	arena->ro_fd = ro_fd;
	arena->status_fd = -1;
	arena->status_bits = (uint64_t*)bits_map;
	arena->owner_task = owner_task;
	arena->owner_alive = true;
	arena->arena_refs = 1; /* owner ref */

	dtape_copy_arena_release_owner(owner_task);

	dtape_copy_arena_lock();
	arena->arena_id = dtape_copy_arena_next_id++;
	if (dtape_copy_arena_next_id == 0) {
		dtape_copy_arena_next_id = 1;
	}
	arena->next = dtape_copy_arenas_head;
	dtape_copy_arenas_head = arena;
	*out_arena_id = arena->arena_id;
	dtape_copy_arena_unlock();

	*out_status_fd = status_ro_fd;
	return 0;
}

int dtape_copy_arena_open_ro(
	uint64_t arena_id,
	int* out_ro_fd,
	uint64_t* out_size)
{
	if (out_ro_fd) *out_ro_fd = -1;
	if (out_size) *out_size = 0;
	if (arena_id == 0 || !out_ro_fd || !out_size) {
		return -22;
	}
	int borrowed_ro_fd = -1;
	dtape_copy_arena_lock();
	dtape_copy_arena_t* arena = dtape_copy_arena_find_locked(arena_id);
	if (arena && arena->ro_fd >= 0) {
		borrowed_ro_fd = arena->ro_fd;
		arena->arena_refs++;
	}
	dtape_copy_arena_unlock();
	if (!arena || borrowed_ro_fd < 0) {
		return -2; /* -ENOENT */
	}
	int dup_fd = fcntl(borrowed_ro_fd, DTAPE_F_DUPFD_CLOEXEC, 0);
	dtape_copy_arena_release_ref(arena);
	if (dup_fd < 0) {
		return -5;
	}
	*out_ro_fd = dup_fd;
	*out_size = XSIM_COPY_ARENA_BYTES;
	return 0;
}

/* Must be called with named_vm_lock held on map. */
static void dtape_backing_cache_prune(vm_map_t map) {
	if (!map || map == kernel_map || map->backing_cache_count == 0) {
		return;
	}
	if (!dtape_hooks->task_filter_mapped_vma_inodes || !map->dtape_task) {
		return;
	}
	uint32_t count = map->backing_cache_count;
	dtape_vma_inode_key_t* keys = malloc((size_t)count * sizeof(*keys));
	bool* keep = malloc((size_t)count * sizeof(*keep));
	if (!keys || !keep) {
		free(keys);
		free(keep);
		return;
	}
	uint32_t n = 0;
	for (dtape_backing_cache_entry_t* node = map->backing_cache; node && n < count; node = node->next) {
		keys[n].dev_major = node->dev_major;
		keys[n].dev_minor = node->dev_minor;
		keys[n].inode = node->inode;
		keep[n] = true;
		n++;
	}
	if (n == 0) {
		free(keys);
		free(keep);
		return;
	}
	dtape_hooks->task_filter_mapped_vma_inodes(map->dtape_task->context, keys, keep, n);
	uint32_t idx = 0;
	dtape_backing_cache_entry_t** cursor = &map->backing_cache;
	while (*cursor && idx < n) {
		dtape_backing_cache_entry_t* node = *cursor;
		if (!keep[idx++]) {
			*cursor = node->next;
			if (node->fd >= 0) {
				close(node->fd);
			}
			free(node);
			if (map->backing_cache_count > 0) {
				map->backing_cache_count--;
			}
		} else {
			cursor = &node->next;
		}
	}
	free(keys);
	free(keep);
};

/* Must be called with named_vm_lock held on map. Takes ownership of fd. */
static void dtape_backing_cache_put(vm_map_t map, uint32_t dev_major, uint32_t dev_minor, uint64_t inode, int fd, bool writable) {
	if (fd < 0) {
		return;
	}
	if (!map || map == kernel_map || inode == 0) {
		close(fd);
		return;
	}
	for (dtape_backing_cache_entry_t* node = map->backing_cache; node; node = node->next) {
		if (node->dev_major == dev_major && node->dev_minor == dev_minor && node->inode == inode) {
			if (writable && !node->writable) {
				if (node->fd >= 0) {
					close(node->fd);
				}
				node->fd = fd;
				node->writable = true;
			} else {
				close(fd);
			}
			return;
		}
	}
	if (map->backing_cache_count >= map->backing_cache_prune_watermark) {
		dtape_backing_cache_prune(map);
		uint32_t next_wm = map->backing_cache_count + 128;
		map->backing_cache_prune_watermark = next_wm < 256 ? 256 : next_wm;
	}
	dtape_backing_cache_entry_t* entry = malloc(sizeof(*entry));
	if (!entry) {
		close(fd);
		return;
	}
	entry->dev_major = dev_major;
	entry->dev_minor = dev_minor;
	entry->inode = inode;
	entry->fd = fd;
	entry->writable = writable;
	entry->next = map->backing_cache;
	map->backing_cache = entry;
	map->backing_cache_count++;
};

/* Must be called with named_vm_lock held on map. */
static int dtape_backing_cache_lookup(vm_map_t map, uint32_t dev_major, uint32_t dev_minor, uint64_t inode, bool writable) {
	if (!map || map == kernel_map || inode == 0) {
		return -1;
	}
	dtape_backing_cache_entry_t** prev = &map->backing_cache;
	for (dtape_backing_cache_entry_t* node = map->backing_cache; node; ) {
		if (node->dev_major == dev_major && node->dev_minor == dev_minor && node->inode == inode) {
			if (writable && !node->writable) {
				return -1;
			}
			if (node != map->backing_cache) {
				*prev = node->next;
				node->next = map->backing_cache;
				map->backing_cache = node;
			}
			if (!writable && node->writable) {
				return dtape_reopen_descriptor_readonly(node->fd);
			}
			return fcntl(node->fd, DTAPE_F_DUPFD_CLOEXEC, 0);
		}
		prev = &node->next;
		node = node->next;
	}
	return -1;
};

/* Named-entry extraction and server VM mutation use the same map barrier.
 * The client barrier separately covers local mmap/munmap/mprotect and fork.
 * No thread suspension or copied-page replacement is used for extraction. */
static void dtape_named_vm_lock(vm_map_t map) {
 if (map && map != kernel_map) dtape_mutex_lock(&map->named_vm_lock);
}
static void dtape_named_vm_unlock(vm_map_t map) {
 if (map && map != kernel_map) dtape_mutex_unlock(&map->named_vm_lock);
}
static bool dtape_named_overlap(vm_map_t map, uint64_t address, uint64_t size) {
 if (!map || map == kernel_map || size > UINT64_MAX - address) return false;
 for (dtape_named_mapping_t* p = map->named_mappings; p; p = p->next)
  if (address < p->address + p->size && p->address < address + size) return true;
 return false;
}
static kern_return_t vm_map_remove_xsim_unlocked(vm_map_t map, vm_map_offset_t start, vm_map_offset_t end, boolean_t flags) {
	if (map == kernel_map) {
		if (munmap((void*)start, end - start) < 0) {
			return KERN_FAILURE;
		}
		return KERN_SUCCESS;
	} else {
		if (dtape_hooks->task_free_pages(map->dtape_task->context, start, dtape_byte_count_to_page_count_round_down(end - start)) < 0) {
			return KERN_FAILURE;
		}
		dtape_map_unregister_shared_memory(map, start, end - start);
		return KERN_SUCCESS;
	}
};
kern_return_t vm_map_remove(vm_map_t map, vm_map_offset_t start, vm_map_offset_t end, boolean_t flags) {
 dtape_named_vm_lock(map);
 if (map && map != kernel_map) {
  if (dtape_hooks->task_named_has_partial_overlap && map->dtape_task) {
   if (dtape_hooks->task_named_has_partial_overlap(map->dtape_task->context, start, end)) {
    dtape_named_vm_unlock(map); return KERN_NOT_SUPPORTED;
   }
  } else {
   for (dtape_named_mapping_t* p = map->named_mappings; p; p = p->next)
    if (start < p->address + p->size && p->address < end && (start > p->address || end < p->address + p->size)) {
     dtape_named_vm_unlock(map); return KERN_NOT_SUPPORTED;
    }
  }
 }
 kern_return_t result = vm_map_remove_xsim_unlocked(map, start, end, flags);
 if (result == KERN_SUCCESS && map && map != kernel_map) {
  if (dtape_hooks->task_named_remove_covered && map->dtape_task) {
   dtape_hooks->task_named_remove_covered(map->dtape_task->context, start, end);
  } else {
   dtape_named_mapping_t** cursor = &map->named_mappings;
   while (*cursor) {
    dtape_named_mapping_t* p = *cursor;
    if (start <= p->address && p->address + p->size <= end) {*cursor = p->next; free(p);} else cursor = &p->next;
   }
  }
 }
 dtape_named_vm_unlock(map); return result;
};

/* A user-map mach_vm_allocate honors the caller's placement request.
 * VM_FLAGS_FIXED is the absence of VM_FLAGS_ANYWHERE and demands exactly
 * *addr; libmalloc's large_try_realloc_in_place relies on that to grow a
 * block in place and never re-checks the address, so answering with a
 * different region leaves a hole behind the block and the next copy faults. */
static kern_return_t mach_vm_allocate_user_xsim_unlocked(vm_map_t map, mach_vm_offset_t* addr, mach_vm_size_t size, int flags) {
	const uint64_t page_size = (uint64_t)sysconf(_SC_PAGESIZE);
	const uint64_t page_mask = page_size - 1;
	if (size == 0) {
		return KERN_SUCCESS;
	}
	if (size > UINT64_MAX - page_mask) {
		return KERN_INVALID_ARGUMENT;
	}
	if (flags & VM_FLAGS_ANYWHERE) {
		uintptr_t tmp = dtape_hooks->task_allocate_pages(map->dtape_task->context, dtape_byte_count_to_page_count_round_up(size), PROT_READ | PROT_WRITE, 0, dtape_memory_flag_none);
		if (tmp == 0) {
			return KERN_RESOURCE_SHORTAGE;
		}
		*addr = tmp;
		return KERN_SUCCESS;
	}
	const uint64_t requested = *addr;
	if (requested == 0) {
		return KERN_INVALID_ADDRESS;
	}
	if (size > UINT64_MAX - requested || size + requested > UINT64_MAX - page_mask) {
		return KERN_INVALID_ARGUMENT;
	}
	const uint64_t start = requested & ~page_mask;
	const uint64_t end = (requested + size + page_mask) & ~page_mask;
	const bool overwrite = (flags & VM_FLAGS_OVERWRITE) != 0;
	dtape_memory_flags_t mem_flags = dtape_memory_flag_fixed;
	if (overwrite) {
		/* Replacing part of a named-entry mapping cannot be done truthfully. */
		if (dtape_hooks->task_named_has_partial_overlap && map->dtape_task &&
		    dtape_hooks->task_named_has_partial_overlap(map->dtape_task->context, start, end)) {
			return KERN_NOT_SUPPORTED;
		}
		mem_flags |= dtape_memory_flag_overwrite;
	}
	uintptr_t tmp = dtape_hooks->task_allocate_pages(map->dtape_task->context, (size_t)((end - start) / page_size), PROT_READ | PROT_WRITE, (uintptr_t)start, mem_flags);
	if (tmp == 0) {
		return KERN_NO_SPACE;
	}
	if (tmp != (uintptr_t)start) {
		dtape_hooks->task_free_pages(map->dtape_task->context, tmp, (size_t)((end - start) / page_size));
		return KERN_NO_SPACE;
	}
	if (overwrite && dtape_hooks->task_named_remove_covered && map->dtape_task) {
		dtape_hooks->task_named_remove_covered(map->dtape_task->context, start, end);
	}
	*addr = tmp;
	return KERN_SUCCESS;
}

static kern_return_t mach_vm_allocate_kernel_xsim_unlocked(vm_map_t map, mach_vm_offset_t* addr, mach_vm_size_t size, int flags, vm_tag_t tag) {
	if (map == kernel_map) {
		vm_offset_t tmp;
		kern_return_t kr = kernel_memory_allocate(map, &tmp, size, VM_MAP_PAGE_MASK(map), flags, tag);
		if (kr == KERN_SUCCESS) {
			*addr = tmp;
		}
		return kr;
	}
	return mach_vm_allocate_user_xsim_unlocked(map, addr, size, flags);
};
kern_return_t mach_vm_allocate_kernel(vm_map_t map, mach_vm_offset_t* addr, mach_vm_size_t size, int flags, vm_tag_t tag) {
 if (map == VM_MAP_NULL) return KERN_INVALID_ARGUMENT;
 dtape_named_vm_lock(map);
 kern_return_t result = mach_vm_allocate_kernel_xsim_unlocked(map, addr, size, flags, tag);
 dtape_named_vm_unlock(map); return result;
};

/*
 * xsim v40: MAP_MEM_VM_SHARE named entries backed by the actual Linux file
 * behind a shared mapping.
 *
 * XNU xnu-12377.1.9 osfmk/vm/vm_memory_entry.c:742-751 extracts the range
 * with copy=FALSE and VM_INHERIT_SHARE and keeps the requested protection at
 * :848-860; later mappings must stay within that protection
 * (osfmk/vm/vm_map.c:4182-4190) and size (:4196-4199). Linux can only share
 * pages that already belong to a shared object, so a private mapping stays
 * truthfully unsupported; the server opens the mapped file itself through
 * /proc/<pid>/map_files (CAP_SYS_ADMIN) and never copies page contents.
 */

static int dtape_open_region_backing(vm_map_t target_map, const dtape_memory_region_info_t* region, bool writable, uint32_t* out_maj, uint32_t* out_min, uint64_t* out_ino, int* out_kind) {
	dtape_task_t* task = target_map->dtape_task;
	uint64_t end = region->start_address + region->page_count * (uint64_t)sysconf(_SC_PAGESIZE);
	int pid = dtape_hooks->task_linux_pid(task->context);

	if (out_maj) *out_maj = region->dev_major;
	if (out_min) *out_min = region->dev_minor;
	if (out_ino) *out_ino = region->inode;
	if (out_kind) *out_kind = 4;

	if (pid <= 0) {
		return -1;
	}

	if (dtape_hooks->task_lookup_registered_backing) {
		if (region->inode != 0) {
			int reg_fd = dtape_hooks->task_lookup_registered_backing(
				task->context, region->dev_major, region->dev_minor, region->inode, writable);
			if (reg_fd >= 0) {
				if (out_kind) *out_kind = 3;
				if (out_maj) *out_maj = region->dev_major;
				if (out_min) *out_min = region->dev_minor;
				if (out_ino) *out_ino = region->inode;
				return reg_fd;
			}
		} else if (dtape_hooks->task_vma_identity) {
			uint32_t maj = 0, min = 0;
			uint64_t ino = 0;
			if (dtape_hooks->task_vma_identity(task->context, region->start_address, end, &maj, &min, &ino) && ino != 0) {
				int reg_fd = dtape_hooks->task_lookup_registered_backing(
					task->context, maj, min, ino, writable);
				if (reg_fd >= 0) {
					if (out_kind) *out_kind = 3;
					if (out_maj) *out_maj = maj;
					if (out_min) *out_min = min;
					if (out_ino) *out_ino = ino;
					return reg_fd;
				}
			}
		}
	}

	// an object the server keeps for a mapping of a task: shared anonymous memory or a remapped range
	if (region->shared && region->inode != 0) {
		dtape_map_shared_descriptor_t* descriptor = dtape_map_shared_descriptor_find(dtape_region_device(region), region->inode);
		if (descriptor) {
			int known_fd = writable ? fcntl(descriptor->memfd, DTAPE_F_DUPFD_CLOEXEC, 0)
			                        : dtape_reopen_descriptor_readonly(descriptor->memfd);
			dtape_map_shared_descriptor_release(descriptor);
			if (known_fd >= 0) {
				if (out_kind) *out_kind = 3;
				return known_fd;
			}
		}
	}

	if (!dtape_map_files_blocked && dtape_hooks->task_map_files_blocked && dtape_hooks->task_map_files_blocked()) {
		dtape_map_files_blocked = true;
	}

	if (dtape_map_files_blocked && target_map->backing_cache) {
		if (region->inode != 0) {
			int cached = dtape_backing_cache_lookup(target_map, region->dev_major, region->dev_minor, region->inode, writable);
			if (cached >= 0) {
				if (out_kind) *out_kind = 3;
				if (out_maj) *out_maj = region->dev_major;
				if (out_min) *out_min = region->dev_minor;
				if (out_ino) *out_ino = region->inode;
				return cached;
			}
		} else if (dtape_hooks->task_vma_identity) {
			uint32_t maj = 0, min = 0;
			uint64_t ino = 0;
			if (dtape_hooks->task_vma_identity(task->context, region->start_address, end, &maj, &min, &ino) && ino != 0) {
				int cached = dtape_backing_cache_lookup(target_map, maj, min, ino, writable);
				if (cached >= 0) {
					if (out_kind) *out_kind = 3;
					if (out_maj) *out_maj = maj;
					if (out_min) *out_min = min;
					if (out_ino) *out_ino = ino;
					return cached;
				}
			}
		}
	}

	if (dtape_hooks->task_open_region_backing) {
		bool blocked = false;
		uint32_t maj = region->dev_major, min = region->dev_minor;
		uint64_t ino = region->inode;
		int cache_fd = -1;
		bool cache_writable = false;
		char diag[384] = {0};
		int fd = dtape_hooks->task_open_region_backing(
			task->context,
			region->start_address,
			end,
			writable,
			&blocked,
			&maj,
			&min,
			&ino,
			&cache_fd,
			&cache_writable,
			diag,
			sizeof(diag));
		if (blocked) {
			dtape_map_files_blocked = true;
		}
		if (out_maj) *out_maj = maj;
		if (out_min) *out_min = min;
		if (out_ino) *out_ino = ino;
		if (fd < 0 && ino != 0 && target_map->backing_cache) {
			if (cache_fd >= 0) {
				close(cache_fd);
			}
			fd = dtape_backing_cache_lookup(target_map, maj, min, ino, writable);
			if (fd >= 0) {
				if (out_kind) *out_kind = 3;
				return fd;
			}
		}
		if (fd >= 0 && out_kind) {
			*out_kind = 4;
		}
		if (fd >= 0 && cache_fd >= 0) {
			if (ino != 0) {
				if (dtape_hooks->task_cache_registered_backing) {
					dtape_hooks->task_cache_registered_backing(task->context, maj, min, ino, cache_fd, cache_writable);
				} else {
					dtape_backing_cache_put(target_map, maj, min, ino, cache_fd, cache_writable);
				}
			} else {
				close(cache_fd);
			}
		} else if (cache_fd >= 0) {
			close(cache_fd);
		}
		if (fd < 0) {
			dtape_log_warning("XSIM_REGION_BACKING_FAIL pid=%d range=0x%llx-0x%llx writable=%d dev=%u:%u ino=%llu cache_n=%u diag=%s",
				pid, (unsigned long long)region->start_address, (unsigned long long)end,
				writable ? 1 : 0, maj, min, (unsigned long long)ino,
				target_map->backing_cache_count, diag[0] ? diag : "none");
		}
		return fd;
	}

	char path[128];
	char* cursor = path;
	cursor = dtape_append_string(cursor, "/proc/");
	cursor = dtape_append_number(cursor, (uint64_t)pid, 10);
	cursor = dtape_append_string(cursor, "/map_files/");
	cursor = dtape_append_number(cursor, region->start_address, 16);
	*cursor++ = '-';
	cursor = dtape_append_number(cursor, end, 16);
	*cursor = '\0';

	return open(path, (writable ? DTAPE_O_RDWR : DTAPE_O_RDONLY) | DTAPE_O_CLOEXEC);
};

// A host mapping can begin inside a shared descriptor, for example after mprotect
// splits the mapping or a caller maps only part of a named entry.
static dtape_map_shared_descriptor_t* dtape_descriptor_for_region(
		const dtape_memory_region_info_t* region, uintptr_t address, size_t size,
		uint64_t* byte_offset) {
	if (!region->shared || address < region->start_address)
		return NULL;

	uint64_t relative = address - region->start_address;
	if (relative > UINT64_MAX - region->map_offset)
		return NULL;

	uint64_t offset = region->map_offset + relative;
	dtape_map_shared_descriptor_t* descriptor =
		dtape_map_shared_descriptor_find(dtape_region_device(region), region->inode);
	if (!descriptor)
		return NULL;
	if (offset > descriptor->size || size > descriptor->size - offset) {
		dtape_map_shared_descriptor_release(descriptor);
		return NULL;
	}

	*byte_offset = offset;
	return descriptor;
};

static vm_prot_t dtape_region_vm_protection(const dtape_memory_region_info_t* region) {
	vm_prot_t protection = VM_PROT_NONE;
	if (region->protection & dtape_memory_protection_read) {
		protection |= VM_PROT_READ;
	}
	if (region->protection & dtape_memory_protection_write) {
		protection |= VM_PROT_WRITE;
	}
	if (region->protection & dtape_memory_protection_execute) {
		protection |= VM_PROT_EXECUTE;
	}
	return protection;
};

static int dtape_linux_protection(vm_prot_t protection) {
	int prot = 0;
	if (protection & VM_PROT_READ) {
		prot |= PROT_READ;
	}
	if (protection & VM_PROT_WRITE) {
		prot |= PROT_WRITE;
	}
	if (protection & VM_PROT_EXECUTE) {
		prot |= PROT_EXEC;
	}
	return prot;
};

#include "named-copy.h"
#include "named-create.h"
#include "memory-entry-share.h"
#include "memory-entry-extent.h"

static kern_return_t dtape_alloc_named_entry_port_ex(
	boolean_t make_copy,
	uint64_t data_offset,
	vm_prot_t protections,
	uint64_t map_size,
	int fd,
	bool owns_fd,
	uint64_t backing_offset,
	uint32_t backing_maj,
	uint32_t backing_min,
	uint64_t backing_ino,
	ipc_port_t* out_handle
) {
	vm_named_entry_t entry = kalloc(sizeof(*entry));
	if (!entry) {
		if (owns_fd && fd >= 0) close(fd);
		return KERN_RESOURCE_SHORTAGE;
	}
	memset(entry, 0, sizeof(*entry));
	named_entry_lock_init(entry);
	entry->backing.copy = VM_MAP_COPY_NULL;
	entry->is_object = FALSE;
	entry->is_sub_map = FALSE;
	entry->is_copy = make_copy;
	entry->internal = FALSE;
	entry->offset = 0;
	entry->data_offset = data_offset;
	entry->protection = protections;
	entry->size = map_size;
	entry->ref_count = 1;
	entry->dtape_purgable_state = VM_PURGABLE_DENY;
	entry->dtape_backing_fd = fd;
	entry->dtape_ro_fd = -1;
	entry->dtape_owns_backing_fd = (owns_fd && fd >= 0) ? 1 : 0;
	entry->dtape_backing_offset = backing_offset;
	entry->dtape_backing_dev_major = backing_maj;
	entry->dtape_backing_dev_minor = backing_min;
	entry->dtape_backing_inode = backing_ino;

	ipc_port_t handle = ipc_kobject_alloc_port((ipc_kobject_t)entry, IKOT_NAMED_ENTRY,
		IPC_KOBJECT_ALLOC_MAKE_SEND | IPC_KOBJECT_ALLOC_NSREQUEST);
	if (!IP_VALID(handle)) {
		named_entry_lock_destroy(entry);
		kfree(entry, sizeof(*entry));
		if (owns_fd && fd >= 0) close(fd);
		return KERN_RESOURCE_SHORTAGE;
	}
	*out_handle = handle;
	return KERN_SUCCESS;
}

static kern_return_t dtape_alloc_named_entry_port(
	boolean_t make_copy,
	uint64_t data_offset,
	vm_prot_t protections,
	uint64_t map_size,
	int fd,
	uint64_t backing_offset,
	uint32_t backing_maj,
	uint32_t backing_min,
	uint64_t backing_ino,
	ipc_port_t* out_handle
) {
	return dtape_alloc_named_entry_port_ex(
		make_copy, data_offset, protections, map_size, fd, true,
		backing_offset, backing_maj, backing_min, backing_ino, out_handle);
}

// The page size of the program that owns `map`
static uint64_t dtape_map_page_size(vm_map_t map) {
	const uint64_t server_page_size = (uint64_t)sysconf(_SC_PAGESIZE);
#if __aarch64__
	return server_page_size;
#else
	return xsim_task_page_size(map->dtape_task && map->dtape_task->architecture == dserver_rpc_architecture_arm64, server_page_size);
#endif
}

// Whether one mapping covers the whole extent; `region` is that mapping
static bool dtape_region_covers(vm_map_t map, const struct xsim_entry_extent* extent, uint64_t page_size, dtape_memory_region_info_t* region) {
	return dtape_hooks->task_get_memory_region_info(map->dtape_task->context, extent->start, region) &&
		region->start_address <= extent->start &&
		region->start_address + region->page_count * page_size >= extent->start + extent->size;
}

static kern_return_t _mach_make_memory_entry_xsim_unlocked(vm_map_t target_map, memory_object_size_t* size, memory_object_offset_t offset, vm_prot_t permission, ipc_port_t* object_handle, ipc_port_t parent_entry) {
	memory_object_size_t requested = *size;
	vm_prot_t protections = permission & VM_PROT_ALL;
	bool make_copy = (permission & MAP_MEM_VM_COPY) != 0;
	uint64_t page_size = (uint64_t)sysconf(_SC_PAGESIZE);
	uint64_t map_start, map_end, map_size, region_end;
	struct xsim_entry_extent extent, server_extent;
	dtape_memory_region_info_t region;
	ipc_port_t handle = IPC_PORT_NULL;
	int fd, copy_fd = -1;

	/* XNU vm_memory_entry.c:114-135 clears both outputs on every failure.
	 * MIG owns these local output pointers, not client memory. */
	*size = 0;
	*object_handle = IPC_PORT_NULL;

	if (target_map == VM_MAP_NULL || target_map == kernel_map) {
		return KERN_INVALID_TASK;
	}

	if (permission & MAP_MEM_NAMED_CREATE) {
		if (parent_entry != IPC_PORT_NULL) return KERN_NOT_SUPPORTED;
		return dtape_named_create(requested, offset, permission, size, object_handle);
	}

	/* Only the share flavour on an existing mapping has a backend: no parent
	 * entry, no cache mode, no named create/copy/reuse or 4K-data variant;
	 * a protection mask narrows to the region's protections (memory-entry-share.h). USE_DATA_ADDR records the byte offset within the
	 * same shared backing; it does not change the source mapping.
	 * XNU xnu-12377.1.9 vm_memory_entry.c:88,101-107,848-855,903-904. */
	if (parent_entry != IPC_PORT_NULL || protections == VM_PROT_NONE ||
	    (make_copy ? (permission & ~(VM_PROT_ALL | VM_PROT_IS_MASK | MAP_MEM_USE_DATA_ADDR)) != MAP_MEM_VM_COPY :
	     !xsim_share_flags_supported((unsigned int)permission))) {
		return KERN_NOT_SUPPORTED;
	}

	/* XNU rounds to the pages of the target map, and a receiver maps whole pages of its own: an entry that ends at a
	 * smaller server page is too small for it (memory-entry-extent.h). */
	if (!xsim_entry_extent(offset, requested, dtape_map_page_size(target_map), &extent) ||
	    !xsim_entry_extent(offset, requested, page_size, &server_extent)) {
		return KERN_INVALID_ARGUMENT;
	}
	/* A file or fixed mapping may still end inside a page of the program: then only the server's pages are there. A copy
	 * needs readable memory, which can be several mappings; sharing needs one mapping. */
	if (extent.size != server_extent.size) {
		if (make_copy) {
			copy_fd = dtape_named_copy_fd(target_map, extent.start, extent.size);
			if (copy_fd < 0) extent = server_extent;
		} else if (!dtape_region_covers(target_map, &extent, page_size, &region)) {
			extent = server_extent;
		}
	}
	map_start = extent.start;
	map_size = extent.size;
	map_end = map_start + map_size;

	uint32_t backing_maj = 0, backing_min = 0;
	uint64_t backing_ino = 0;
	uint64_t entry_backing_offset = 0;

	if (make_copy) {
		fd = copy_fd >= 0 ? copy_fd : dtape_named_copy_fd(target_map, map_start, map_size);
		if (fd < 0) {
			if (!dtape_hooks->task_get_memory_region_info(target_map->dtape_task->context, map_start, &region)) {
				return KERN_INVALID_ADDRESS;
			}
			region_end = region.start_address + region.page_count * page_size;
			if (region.start_address > map_start || region_end < map_end) {
				dtape_log_debug("make_memory_entry: range 0x%llx+0x%llx spans more than one actual mapping", (unsigned long long)map_start, (unsigned long long)map_size);
				return KERN_NOT_SUPPORTED;
			}
			if (!(dtape_region_vm_protection(&region) & VM_PROT_READ)) return KERN_PROTECTION_FAILURE;
			return KERN_RESOURCE_SHORTAGE;
		}
	} else {
		if (!dtape_hooks->task_get_memory_region_info(target_map->dtape_task->context, map_start, &region)) {
			return KERN_INVALID_ADDRESS;
		}
		region_end = region.start_address + region.page_count * page_size;

		/* XNU can extract several map entries; this backend shares one actual mapping. */
		if (region.start_address > map_start || region_end < map_end) {
			dtape_log_debug("make_memory_entry: range 0x%llx+0x%llx spans more than one actual mapping", (unsigned long long)map_start, (unsigned long long)map_size);
			return KERN_NOT_SUPPORTED;
		}

		unsigned int granted;
		int backing_kind = 4;
		/* VM_PROT_IS_MASK: libxpc's xpc_shmem_create_readonly asks READ|IS_MASK|VM_SHARE
		 * (libxpc 0x18cc2); measured 2026-11-20 on the icon store mapping. */
		if (!xsim_share_grant((unsigned int)permission, (unsigned int)dtape_region_vm_protection(&region), &granted)) return KERN_PROTECTION_FAILURE;
		protections = (vm_prot_t)granted;
		/* A COPY snapshot does not supply the missing private SHARE backend. */
		if (!region.shared) return KERN_NOT_SUPPORTED;
		fd = dtape_open_region_backing(target_map, &region, (protections & VM_PROT_WRITE) != 0, &backing_maj, &backing_min, &backing_ino, &backing_kind);
		if (fd < 0) {
			return KERN_NOT_SUPPORTED;
		}
		entry_backing_offset = region.map_offset + (map_start - region.start_address);
	}

	uint64_t data_offset = (permission & MAP_MEM_USE_DATA_ADDR) ? offset - map_start : 0;
	kern_return_t alloc_kr = dtape_alloc_named_entry_port(
		make_copy, data_offset, protections, map_size, fd, entry_backing_offset,
		backing_maj, backing_min, backing_ino, &handle);
	if (alloc_kr != KERN_SUCCESS) {
		return alloc_kr;
	}

	/* vm_memory_entry.c:903-904: report the extent after the data offset.
	 * Mapping without VM_FLAGS_RETURN_DATA_ADDR still starts at the page
	 * base (vm_map.c:4165-4173). RETURN_DATA_ADDR maps the byte offset. */
	*size = map_size - data_offset;
	*object_handle = handle;
	return KERN_SUCCESS;
};
kern_return_t _mach_make_memory_entry(vm_map_t target_map, memory_object_size_t* size, memory_object_offset_t offset, vm_prot_t permission, ipc_port_t* object_handle, ipc_port_t parent_entry) {
 if (target_map != current_map()) { *size = 0; *object_handle = IPC_PORT_NULL; return KERN_NOT_SUPPORTED; }
 dtape_named_vm_lock(target_map);
 kern_return_t result = _mach_make_memory_entry_xsim_unlocked(target_map, size, offset, permission, object_handle, parent_entry);
 dtape_named_vm_unlock(target_map); return result;
};

kern_return_t mach_memory_entry_access_tracking(ipc_port_t entry_port, int* access_tracking, uint32_t* access_tracking_reads, uint32_t* access_tracking_writes) {
	// access tracking is not available (as on release XNU kernels)
	return KERN_NOT_SUPPORTED;
};

// Moves memory to the account of a task (vm_user.c). Accounts are Linux's here, so only the arguments are checked.
kern_return_t mach_memory_entry_ownership(ipc_port_t entry_port, task_t owner, int ledger_tag, int ledger_flags) {
	if (owner != current_task() || (ledger_flags & VM_LEDGER_FLAG_NO_FOOTPRINT) || ledger_tag == VM_LEDGER_TAG_NETWORK) {
		// this needs an entitlement
		return KERN_NO_ACCESS;
	}
	if ((ledger_flags & ~VM_LEDGER_FLAGS) || ledger_tag <= 0 || ledger_tag > VM_LEDGER_TAG_MAX) {
		return KERN_INVALID_ARGUMENT;
	}
	if (!IP_VALID(entry_port) || ip_kotype(entry_port) != IKOT_NAMED_ENTRY) {
		return KERN_INVALID_ARGUMENT;
	}
	vm_named_entry_t entry = (vm_named_entry_t) ip_get_kobject(entry_port);
	return entry && !entry->is_sub_map && !entry->is_copy ? KERN_SUCCESS : KERN_INVALID_ARGUMENT;
};

kern_return_t mach_memory_entry_purgable_control(ipc_port_t entry_port, vm_purgable_t control, int* state) {
	return KERN_NOT_SUPPORTED;
};

kern_return_t mach_memory_info(host_priv_t host, mach_zone_name_array_t* namesp, mach_msg_type_number_t* namesCntp, mach_zone_info_array_t* infop, mach_msg_type_number_t* infoCntp, mach_memory_info_array_t* memoryInfop, mach_msg_type_number_t* memoryInfoCntp) {
	// guest-reachable through MIG.
	// No zone allocator here; XNU answers this way when its zone info is unavailable to the caller.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	return KERN_FAILURE;
};

kern_return_t mach_memory_object_memory_entry(host_t host, boolean_t internal, vm_size_t size, vm_prot_t permission, memory_object_t pager, ipc_port_t* entry_handle) {
	// guest-reachable through MIG.
	// There are no pagers (convert_port_to_memory_object() gives none); mach_make_memory_entry_64() makes entries.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	if (pager != MEMORY_OBJECT_NULL || !internal) {
		return KERN_INVALID_ARGUMENT;
	}
	dtape_stub_safe("anonymous entry without a map");
	return KERN_NOT_SUPPORTED;
};

kern_return_t mach_memory_object_memory_entry_64(host_t host, boolean_t internal, vm_object_offset_t size, vm_prot_t permission, memory_object_t pager, ipc_port_t* entry_handle) {
	// guest-reachable through MIG.
	// There are no pagers (convert_port_to_memory_object() gives none); mach_make_memory_entry_64() makes entries.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	if (pager != MEMORY_OBJECT_NULL || !internal) {
		return KERN_INVALID_ARGUMENT;
	}
	dtape_stub_safe("anonymous entry without a map");
	return KERN_NOT_SUPPORTED;
};

void pmap_require(pmap_t pmap) {
	dtape_stub_safe();
};

kern_return_t vm_allocate_cpm(host_priv_t host_priv, vm_map_t map, vm_address_t* addr, vm_size_t size, int flags) {
	// guest-reachable through MIG.
	// XNU builds without VM_CPM answer KERN_FAILURE.
	return KERN_FAILURE;
};

kern_return_t vm32_mapped_pages_info(vm_map_t map, page_address_array_t* pages, mach_msg_type_number_t* pages_count) {
	// guest-reachable through MIG.
	// XNU without MACH_VM_DEBUG.
	return KERN_FAILURE;
};

kern_return_t vm32_region_info(vm_map_t map, vm32_offset_t address, vm_info_region_t* regionp, vm_info_object_array_t* objectsp, mach_msg_type_number_t* objectsCntp) {
	// guest-reachable through MIG.
	// XNU without MACH_VM_DEBUG.
	return KERN_FAILURE;
};

kern_return_t vm32_region_info_64(vm_map_t map, vm32_offset_t address, vm_info_region_64_t* regionp, vm_info_object_array_t* objectsp, mach_msg_type_number_t* objectsCntp) {
	// guest-reachable through MIG.
	// XNU without MACH_VM_DEBUG.
	return KERN_FAILURE;
};

memory_object_t convert_port_to_memory_object(mach_port_t port) {
	// called by the mach_memory_object_memory_entry(_64) MIG routines for their pager argument.
	// There are no memory object (pager) ports here.
	return MEMORY_OBJECT_NULL;
};

kern_return_t mach_vm_behavior_set(vm_map_t map, mach_vm_offset_t start, mach_vm_size_t size, vm_behavior_t new_behavior) {
	// guest-reachable through MIG.
	// The hints are only advice (Linux pages them as it likes); accepted after XNU's argument checks.
	if (map == VM_MAP_NULL || start + size < start) {
		return KERN_INVALID_ARGUMENT;
	}
	if (size == 0) {
		return KERN_SUCCESS;
	}
	switch (new_behavior) {
		case VM_BEHAVIOR_DEFAULT: case VM_BEHAVIOR_RANDOM: case VM_BEHAVIOR_SEQUENTIAL: case VM_BEHAVIOR_RSEQNTL:
		case VM_BEHAVIOR_ZERO_WIRED_PAGES: case VM_BEHAVIOR_WILLNEED: case VM_BEHAVIOR_DONTNEED: case VM_BEHAVIOR_FREE:
		case VM_BEHAVIOR_REUSABLE: case VM_BEHAVIOR_REUSE: case VM_BEHAVIOR_CAN_REUSE: case VM_BEHAVIOR_PAGEOUT:
			return KERN_SUCCESS;
		default:
			return KERN_INVALID_ARGUMENT;
	}
};

kern_return_t mach_vm_inherit(vm_map_t map, mach_vm_offset_t start, mach_vm_size_t size, vm_inherit_t new_inheritance) {
	// Inheritance is not tracked: a Darling fork is a Linux fork, which copies private mappings. VM_INHERIT_COPY
	// is therefore what every mapping already does and is accepted (after XNU's argument checks); sharing the
	// range with a child, or leaving it out of the child, cannot be done and is refused rather than ignored.
	if (map == VM_MAP_NULL || start + size < start || new_inheritance > VM_INHERIT_LAST_VALID) {
		return KERN_INVALID_ARGUMENT;
	}
	return new_inheritance == VM_INHERIT_COPY ? KERN_SUCCESS : KERN_NOT_SUPPORTED;
};

kern_return_t mach_vm_machine_attribute(vm_map_t map, mach_vm_address_t addr, mach_vm_size_t size, vm_machine_attribute_t attribute, vm_machine_attribute_val_t* value) {
	// guest-reachable through MIG.
	// x86 keeps caches coherent: XNU's pmap_attribute() on Intel answers KERN_INVALID_ARGUMENT for everything but
	// MATTR_CACHE, which needs no work.
	if (map == VM_MAP_NULL || addr + size < addr) {
		return KERN_INVALID_ADDRESS;
	}
	if (attribute == MATTR_CACHE) {
		return KERN_SUCCESS;
	}
	return KERN_INVALID_ARGUMENT;
};

static kern_return_t mach_vm_map_external_xsim_unlocked(vm_map_t target_map, mach_vm_offset_t* address, mach_vm_size_t initial_size, mach_vm_offset_t mask, int flags, ipc_port_t port, vm_object_offset_t offset, boolean_t copy, vm_prot_t cur_protection, vm_prot_t max_protection, vm_inherit_t inheritance, vm_prot_t* effective_max_out, uint64_t* mapped_base_out, uint64_t* mapped_size_out) {
	/* A successful reply must describe an actual mapping. Only a named entry
	 * with a Darling backing descriptor has one here; anonymous mappings
	 * through the server and other memory objects stay unsupported. */
	vm_named_entry_t entry;
	uint64_t page_size = (uint64_t)sysconf(_SC_PAGESIZE);
	uint64_t map_size, byte_offset, page_offset, within_page;
	struct xsim_entry_mapping mapping;
	uintptr_t hint = 0, result;
	dtape_memory_flags_t map_flags = dtape_memory_flag_none;
	int fd, temporary = -1;

	if (target_map == VM_MAP_NULL || target_map == kernel_map) {
		return KERN_INVALID_ARGUMENT;
	}
	if (!IP_VALID(port) || ip_kotype(port) != IKOT_NAMED_ENTRY) {
		return KERN_NOT_SUPPORTED;
	}
	entry = (vm_named_entry_t)ip_get_kobject(port);
	if (!entry || entry->dtape_backing_fd < 0) {
		return KERN_NOT_SUPPORTED;
	}

	/* Page-aligned bases satisfy each supported contiguous sub-page mask.
	 * XNU xnu-12377.1.9 vm_map.c:4165-4173,4196-4199,4342-4347,5014:
	 * RETURN_DATA_ADDR adds the entry data offset, maps all covered pages,
	 * then returns the byte address. Other alignment/4K/overwrite/copy modes
	 * remain unsupported. The adapter supplies NONE with MADV_DONTFORK. */
	if ((copy && !entry->is_copy) || !xsim_entry_mask_supported(mask, dtape_map_page_size(target_map)) || (flags & ~(VM_FLAGS_ANYWHERE | VM_FLAGS_FIXED | VM_FLAGS_ALIAS_MASK | VM_FLAGS_RETURN_DATA_ADDR)) || inheritance != VM_INHERIT_SHARE) {
		return KERN_NOT_SUPPORTED;
	}
	/* XNU xnu-12377.1.9 vm_map.c:4142-4191: when both cur and max carry
	 * VM_PROT_IS_MASK with the same mask (used by libxpc for both large
	 * DATA copy=TRUE and xpc_shmem_map copy=FALSE), both resolve to
	 * (requested & entry->protection), so the actual mapped protection
	 * equals the ceiling tracked by server and client. Mixed mask shapes
	 * still need a separate ceiling-query contract. */
	if ((cur_protection | max_protection) & VM_PROT_IS_MASK) {
		if (!(cur_protection & VM_PROT_IS_MASK) || cur_protection != max_protection) {
			return KERN_NOT_SUPPORTED;
		}
		vm_prot_t requested = cur_protection & ~VM_PROT_IS_MASK;
		if (requested & ~VM_PROT_ALL) {
			return KERN_INVALID_ARGUMENT;
		}
		cur_protection = max_protection = requested & entry->protection;
	}
	if (initial_size == 0 || (cur_protection & ~VM_PROT_ALL) || (max_protection & ~VM_PROT_ALL) || (cur_protection & ~max_protection)) {
		return KERN_INVALID_ARGUMENT;
	}
	/* vm_map.c:4182-4190 */
	if ((entry->protection & max_protection) != max_protection || (entry->protection & cur_protection) != cur_protection) {
		return KERN_INVALID_RIGHT;
	}
	if (!(flags & VM_FLAGS_RETURN_DATA_ADDR) && (offset & (page_size - 1))) {
		return KERN_NOT_SUPPORTED;
	}
	if (__builtin_add_overflow(offset, (flags & VM_FLAGS_RETURN_DATA_ADDR) ? entry->data_offset : 0, &byte_offset) ||
	    !xsim_entry_mapping(byte_offset, initial_size, entry->size, dtape_map_page_size(target_map), page_size, &mapping)) {
		return KERN_INVALID_ARGUMENT;
	}
	page_offset = mapping.offset;
	within_page = mapping.within;
	map_size = mapping.size;

	if (!(flags & VM_FLAGS_ANYWHERE)) {
		if (*address & (page_size - 1)) {
			return KERN_INVALID_ARGUMENT;
		}
		hint = *address;
		map_flags = dtape_memory_flag_fixed;
	}

	/* A private COPY-list map receives independent pages. A non-copy
	 * map shares the captured object, as XNU vm_map.c:4451-4500 requires.
	 * Neither operation touches the source task's original mapping. */
	fd = entry->dtape_backing_fd;
	uint64_t file_offset = entry->dtape_backing_offset + page_offset;
	int private_fd = -1;
	if (entry->is_copy && copy && (max_protection & VM_PROT_WRITE)) {
		private_fd = dtape_named_copy_clone(fd, file_offset, map_size);
		if (private_fd < 0) return KERN_RESOURCE_SHORTAGE;
		fd = private_fd;
		file_offset = 0;
	}
	if (!(max_protection & VM_PROT_WRITE) && ((entry->protection & VM_PROT_WRITE) || (entry->is_copy && copy))) {
		temporary = dtape_reopen_descriptor_readonly(fd);
		if (temporary < 0) { if (private_fd >= 0) close(private_fd); return KERN_RESOURCE_SHORTAGE; }
		fd = temporary;
	}
	result = dtape_hooks->task_map_file(target_map->dtape_task->context, fd, map_size / page_size, dtape_linux_protection(cur_protection), hint, file_offset / page_size, map_flags);
	if (temporary >= 0) close(temporary);
	if (private_fd >= 0) close(private_fd);

	if (!result) {
		return KERN_NO_SPACE;
	}

	*address = result + within_page;
	if (effective_max_out) {
		*effective_max_out = max_protection;
	}
	if (mapped_base_out) {
		*mapped_base_out = result;
	}
	if (mapped_size_out) {
		*mapped_size_out = map_size;
	}
	/* The generated kernel stub (_Xmach_vm_map_external) releases the
	 * request's copied send right itself after KERN_SUCCESS. */
	return KERN_SUCCESS;
};
kern_return_t mach_vm_map_external(vm_map_t target_map, mach_vm_offset_t* address, mach_vm_size_t initial_size, mach_vm_offset_t mask, int flags, ipc_port_t port, vm_object_offset_t offset, boolean_t copy, vm_prot_t cur_protection, vm_prot_t max_protection, vm_inherit_t inheritance) {
 if (target_map != current_map()) return KERN_NOT_SUPPORTED;
 dtape_named_vm_lock(target_map);
 bool has_named_overlap = (dtape_hooks->task_named_overlap && target_map->dtape_task)
  ? dtape_hooks->task_named_overlap(target_map->dtape_task->context, *address, initial_size)
  : dtape_named_overlap(target_map, *address, initial_size);
 if (!(flags & VM_FLAGS_ANYWHERE) && has_named_overlap) {
  dtape_named_vm_unlock(target_map); return KERN_NOT_SUPPORTED;
 }
 dtape_named_mapping_t* tracking = NULL;
 if (!dtape_hooks->task_named_add || !target_map->dtape_task) {
  tracking = calloc(1, sizeof(*tracking));
  if (!tracking) {dtape_named_vm_unlock(target_map); return KERN_RESOURCE_SHORTAGE;}
 }
 vm_prot_t effective_max = max_protection;
 uint64_t map_base = 0, map_rounded = 0;
 kern_return_t result = mach_vm_map_external_xsim_unlocked(target_map, address, initial_size, mask, flags, port, offset, copy, cur_protection, max_protection, inheritance, &effective_max, &map_base, &map_rounded);
	if (result == KERN_SUCCESS) {
		if (dtape_hooks->task_named_add && target_map->dtape_task) {
			dtape_hooks->task_named_add(target_map->dtape_task->context, map_base, map_rounded, effective_max);
		} else {
			tracking->address = map_base;
			tracking->size = map_rounded;
			tracking->maximum = effective_max;
			tracking->next = target_map->named_mappings;
			target_map->named_mappings = tracking;
		}
		if (!dtape_map_files_blocked && dtape_hooks->task_map_files_blocked && dtape_hooks->task_map_files_blocked()) {
			dtape_map_files_blocked = true;
		}
		if ((dtape_hooks->task_cache_registered_backing || dtape_map_files_blocked) &&
		    IP_VALID(port) && ip_kotype(port) == IKOT_NAMED_ENTRY) {
			vm_named_entry_t mapped_entry = (vm_named_entry_t)ip_get_kobject(port);
			if (mapped_entry && mapped_entry->dtape_backing_fd >= 0 && !(mapped_entry->is_copy && copy)) {
				uint32_t maj = mapped_entry->dtape_backing_dev_major, min = mapped_entry->dtape_backing_dev_minor;
				uint64_t ino = mapped_entry->dtape_backing_inode;
				if (ino == 0 && dtape_hooks->task_vma_identity) {
					dtape_hooks->task_vma_identity(target_map->dtape_task->context, map_base, map_base + map_rounded, &maj, &min, &ino);
				}
				if (ino != 0) {
					bool cache_w = ((effective_max & VM_PROT_WRITE) != 0) && ((mapped_entry->protection & VM_PROT_WRITE) != 0);
					bool already_cached = dtape_hooks->task_has_registered_backing &&
						dtape_hooks->task_has_registered_backing(target_map->dtape_task->context, maj, min, ino, cache_w);
					if (!already_cached) {
						int cfd = cache_w ? fcntl(mapped_entry->dtape_backing_fd, DTAPE_F_DUPFD_CLOEXEC, 0)
						                  : ((mapped_entry->protection & VM_PROT_WRITE) ? dtape_reopen_descriptor_readonly(mapped_entry->dtape_backing_fd)
						                                                                : fcntl(mapped_entry->dtape_backing_fd, DTAPE_F_DUPFD_CLOEXEC, 0));
						if (cfd >= 0) {
							if (dtape_hooks->task_cache_registered_backing) {
								dtape_hooks->task_cache_registered_backing(target_map->dtape_task->context, maj, min, ino, cfd, cache_w);
							} else {
								dtape_backing_cache_put(target_map, maj, min, ino, cfd, cache_w);
							}
						}
					}
				}
			}
		}
	} else if (tracking) {
		free(tracking);
	}
	dtape_named_vm_unlock(target_map);
	return result;
};

#define XSIM_MAP_NAMED_FLAG_FD_ONLY 0x80000000U
#define XSIM_MAP_NAMED_FLAG_FD_ONLY_RO 0x40000000U
#define XSIM_MAP_NAMED_FLAG_DEALLOC_PORT 0x20000000U
#define XSIM_MAP_NAMED_FLAG_ARENA_OK 0x10000000U

static inline uint64_t dtape_cached_page_size(void) {
	static uint64_t cached = 0;
	uint64_t p = __atomic_load_n(&cached, __ATOMIC_RELAXED);
	if (__builtin_expect(p == 0, 0)) {
		p = (uint64_t)sysconf(_SC_PAGESIZE);
		__atomic_store_n(&cached, p, __ATOMIC_RELAXED);
	}
	return p;
}

int dtape_task_make_named_copy_fast(
	dtape_task_t* task,
	int backing_fd,
	uint64_t map_size,
	uint64_t data_offset,
	uint32_t protections,
	uint32_t* out_port_name)
{
	if (!task || backing_fd < 0 || !out_port_name) {
		if (backing_fd >= 0) close(backing_fd);
		return KERN_INVALID_ARGUMENT;
	}
	*out_port_name = MACH_PORT_NULL;

	vm_map_t target_map = task->xnu_task.map;
	if (!task->xnu_task.active || target_map == VM_MAP_NULL || target_map == kernel_map) {
		close(backing_fd);
		return KERN_INVALID_TASK;
	}

	uint64_t page_size = dtape_cached_page_size();
	if (map_size == 0 || (map_size & (page_size - 1)) != 0 ||
	    data_offset >= page_size || data_offset >= map_size ||
	    (protections & ~VM_PROT_ALL) != 0 || protections == VM_PROT_NONE) {
		close(backing_fd);
		return KERN_INVALID_ARGUMENT;
	}

	ipc_port_t handle = IPC_PORT_NULL;
	kern_return_t alloc_kr = dtape_alloc_named_entry_port(
		TRUE, data_offset, (vm_prot_t)protections, map_size, backing_fd, 0,
		0, 0, 0, &handle);
	if (alloc_kr != KERN_SUCCESS) {
		return alloc_kr;
	}
	if (!(protections & VM_PROT_WRITE)) {
		int seals = fcntl(backing_fd, 1034 /* F_GET_SEALS */);
		if (seals > 0 && (seals & 8 /* F_SEAL_WRITE */) != 0) {
			vm_named_entry_t entry = (vm_named_entry_t)ip_get_kobject(handle);
			if (entry) {
				entry->dtape_ro_sealed = 1;
			}
		}
	}

	/* Consumes handle and destroys it on failure. */
	mach_port_name_t port_name = ipc_port_copyout_send(handle, task->xnu_task.itk_space);
	if (!MACH_PORT_VALID(port_name)) {
		return KERN_RESOURCE_SHORTAGE;
	}

	*out_port_name = port_name;
	return KERN_SUCCESS;
}

int dtape_task_make_named_copy_arena(
	dtape_task_t* task,
	uint64_t arena_id,
	uint32_t slot_idx,
	uint64_t map_size,
	uint64_t data_offset,
	uint32_t protections,
	uint32_t* out_port_name)
{
	if (!task || !out_port_name || arena_id == 0 || slot_idx >= XSIM_COPY_ARENA_SLOTS) {
		return KERN_INVALID_ARGUMENT;
	}
	*out_port_name = MACH_PORT_NULL;

	vm_map_t target_map = task->xnu_task.map;
	if (!task->xnu_task.active || target_map == VM_MAP_NULL || target_map == kernel_map) {
		return KERN_INVALID_TASK;
	}

	uint64_t page_size = dtape_cached_page_size();
	if (map_size == 0 || map_size > XSIM_COPY_ARENA_SLOT_SIZE ||
	    (map_size & (page_size - 1)) != 0 ||
	    data_offset >= page_size || data_offset >= map_size ||
	    (protections & ~VM_PROT_ALL) != 0 || protections == VM_PROT_NONE ||
	    (protections & VM_PROT_WRITE) != 0) {
		return KERN_INVALID_ARGUMENT;
	}

	dtape_copy_arena_lock();
	dtape_copy_arena_t* arena = dtape_copy_arena_find_locked(arena_id);
	if (!arena || !arena->owner_alive || arena->owner_task != task ||
	    arena->ro_fd < 0 || arena->slot_refs[slot_idx] != 0) {
		dtape_copy_arena_unlock();
		return KERN_RESOURCE_SHORTAGE;
	}
	int ro_fd = arena->ro_fd;
	arena->slot_refs[slot_idx] = 1;
	arena->arena_refs++;
	if (arena->status_bits) {
		__atomic_fetch_or(
			&arena->status_bits[slot_idx >> 6],
			(1ULL << (slot_idx & 63u)),
			__ATOMIC_RELEASE);
	}
	dtape_copy_arena_unlock();

	ipc_port_t handle = IPC_PORT_NULL;
	kern_return_t alloc_kr = dtape_alloc_named_entry_port_ex(
		TRUE, data_offset, (vm_prot_t)protections, map_size,
		ro_fd, false, (uint64_t)slot_idx * (uint64_t)XSIM_COPY_ARENA_SLOT_SIZE,
		0, 0, 0, &handle);
	if (alloc_kr != KERN_SUCCESS) {
		dtape_copy_arena_slot_release_ptr(arena, slot_idx);
		return alloc_kr;
	}
	vm_named_entry_t entry = (vm_named_entry_t)ip_get_kobject(handle);
	if (entry) {
		entry->dtape_ro_sealed = 1;
		entry->dtape_copy_arena = arena;
		entry->dtape_copy_arena_slot = slot_idx;
	}

	mach_port_name_t port_name = ipc_port_copyout_send(handle, task->xnu_task.itk_space);
	if (!MACH_PORT_VALID(port_name)) {
		return KERN_RESOURCE_SHORTAGE;
	}

	*out_port_name = port_name;
	return KERN_SUCCESS;
}

int dtape_task_map_named_fast(
	dtape_task_t* task,
	uint32_t port_name,
	uint64_t reserved_addr,
	uint64_t reserved_size,
	uint64_t initial_size,
	uint64_t mask,
	int flags,
	uint64_t offset,
	int copy,
	int cur_protection,
	int max_protection,
	int inheritance,
	int* out_fd,
	uint64_t* out_file_offset,
	uint64_t* out_map_size,
	uint64_t* out_within_page,
	int* out_linux_prot,
	int* out_effective_max,
	int* out_fd_owned,
	void** out_deferred_port,
	uint64_t* out_arena_id,
	uint32_t* out_arena_slot)
{
	if (out_arena_id) *out_arena_id = 0;
	if (out_arena_slot) *out_arena_slot = 0;
	if (!task || !out_fd || !out_file_offset || !out_map_size || !out_within_page || !out_linux_prot || !out_effective_max || !out_fd_owned || !out_deferred_port) {
		return KERN_INVALID_ARGUMENT;
	}
	*out_fd = -1;
	*out_file_offset = 0;
	*out_map_size = 0;
	*out_within_page = 0;
	*out_linux_prot = 0;
	*out_effective_max = 0;
	*out_fd_owned = 0;
	*out_deferred_port = NULL;

	vm_map_t target_map = task->xnu_task.map;
	if (!task->xnu_task.active || target_map == VM_MAP_NULL || target_map == kernel_map) {
		return KERN_INVALID_ARGUMENT;
	}
	if (!MACH_PORT_VALID(port_name)) {
		return KERN_NOT_SUPPORTED;
	}

	if (((uint32_t)flags & XSIM_MAP_NAMED_FLAG_FD_ONLY) != 0) {
		ipc_object_t fd_object = IO_NULL;
		if (ipc_object_copyin(task->xnu_task.itk_space, port_name, MACH_MSG_TYPE_COPY_SEND, &fd_object, 0, NULL, 0) != KERN_SUCCESS) {
			return KERN_NOT_SUPPORTED;
		}
		ipc_port_t fd_port = (ipc_port_t)fd_object;
		if (!IP_VALID(fd_port) || ip_kotype(fd_port) != IKOT_NAMED_ENTRY) {
			if (IP_VALID(fd_port)) {
				ipc_port_release_send(fd_port);
			}
			return KERN_NOT_SUPPORTED;
		}
		vm_named_entry_t fd_entry = (vm_named_entry_t)ip_get_kobject(fd_port);
		if (!fd_entry || fd_entry->dtape_backing_fd < 0 || fd_entry->is_copy ||
		    fd_entry->data_offset != 0 || fd_entry->dtape_backing_offset != 0 ||
		    (fd_entry->protection & (VM_PROT_READ | VM_PROT_WRITE)) != (VM_PROT_READ | VM_PROT_WRITE) ||
		    fd_entry->size == 0 || fd_entry->size < initial_size) {
			ipc_port_release_send(fd_port);
			return KERN_NOT_SUPPORTED;
		}
		*out_fd = fd_entry->dtape_backing_fd;
		*out_fd_owned = 0;
		*out_deferred_port = fd_port;
		*out_file_offset = 0;
		*out_map_size = fd_entry->size;
		*out_within_page = 0;
		*out_linux_prot = dtape_linux_protection(fd_entry->protection);
		*out_effective_max = fd_entry->protection;
		return KERN_SUCCESS;
	}

	if (((uint32_t)flags & XSIM_MAP_NAMED_FLAG_FD_ONLY_RO) != 0) {
		const bool dealloc_port = ((uint32_t)flags & XSIM_MAP_NAMED_FLAG_DEALLOC_PORT) != 0;
		ipc_space_t space = task->xnu_task.itk_space;
		ipc_entry_t entry = IE_NULL;
		if (ipc_right_lookup_write(space, port_name, &entry) != KERN_SUCCESS) {
			return KERN_NOT_SUPPORTED;
		}
		ipc_entry_bits_t bits = entry->ie_bits;
		if ((bits & MACH_PORT_TYPE_DEAD_NAME) != 0 ||
		    (IE_BITS_TYPE(bits) & MACH_PORT_TYPE_SEND) == 0 ||
		    IE_BITS_UREFS(bits) == 0 ||
		    entry->ie_object == IO_NULL) {
			is_write_unlock(space);
			return KERN_NOT_SUPPORTED;
		}
		ipc_port_t candidate = ip_object_to_port(entry->ie_object);
		if (!IP_VALID(candidate)) {
			is_write_unlock(space);
			return KERN_NOT_SUPPORTED;
		}
		ip_lock(candidate);
		if (!ip_active(candidate) ||
		    ip_kotype(candidate) != IKOT_NAMED_ENTRY ||
		    candidate->ip_pinned != 0) {
			ip_unlock(candidate);
			is_write_unlock(space);
			return KERN_NOT_SUPPORTED;
		}
		vm_named_entry_t fd_entry = (vm_named_entry_t)ip_get_kobject(candidate);
		if (!fd_entry || fd_entry->dtape_backing_fd < 0 ||
		    (fd_entry->protection & VM_PROT_READ) == 0 ||
		    (!fd_entry->is_copy && (fd_entry->protection & VM_PROT_WRITE) != 0)) {
			ip_unlock(candidate);
			is_write_unlock(space);
			return KERN_NOT_SUPPORTED;
		}
		uint64_t page_size = dtape_cached_page_size();
		uint64_t byte_offset = 0;
		struct xsim_entry_mapping mapping;
		if (__builtin_add_overflow(offset, fd_entry->data_offset, &byte_offset) ||
		    !xsim_entry_mapping(byte_offset, initial_size, fd_entry->size, dtape_map_page_size(target_map), page_size, &mapping)) {
			ip_unlock(candidate);
			is_write_unlock(space);
			return KERN_NOT_SUPPORTED;
		}
		uint64_t page_offset = mapping.offset;
		uint64_t within_page = mapping.within;
		uint64_t map_size = mapping.size;
		if (map_size == 0) {
			ip_unlock(candidate);
			is_write_unlock(space);
			return KERN_NOT_SUPPORTED;
		}
		int backing_fd = fd_entry->dtape_backing_fd;
		uint64_t file_offset = fd_entry->dtape_backing_offset + page_offset;
		dtape_copy_arena_t* copy_arena = (dtape_copy_arena_t*)fd_entry->dtape_copy_arena;
		uint32_t copy_arena_slot = fd_entry->dtape_copy_arena_slot;
		uint64_t copy_arena_id = 0;
		const bool arena_ok = ((uint32_t)flags & XSIM_MAP_NAMED_FLAG_ARENA_OK) != 0 &&
		                      out_arena_id != NULL && out_arena_slot != NULL;
		if (arena_ok && copy_arena != NULL && copy_arena_slot < XSIM_COPY_ARENA_SLOTS) {
			dtape_copy_arena_lock();
			if (copy_arena->slot_refs[copy_arena_slot] > 0) {
				copy_arena->slot_refs[copy_arena_slot]++;
				copy_arena->arena_refs++;
				copy_arena_id = copy_arena->arena_id;
			}
			dtape_copy_arena_unlock();
		}
		if (copy_arena_id == 0 && (fd_entry->protection & VM_PROT_WRITE) && !fd_entry->dtape_ro_sealed) {
			int cached_ro = dtape_named_entry_cached_ro_fd(fd_entry);
			if (cached_ro < 0) {
				ip_unlock(candidate);
				is_write_unlock(space);
				return KERN_NOT_SUPPORTED;
			}
			backing_fd = cached_ro;
		}
		ip_unlock(candidate);

		ipc_object_t fd_object = IO_NULL;
		ipc_port_t soright = IP_NULL;
		ipc_port_t release_port = IP_NULL;
		int assertcnt = 0;
		mach_msg_type_name_t disp = dealloc_port ? MACH_MSG_TYPE_MOVE_SEND : MACH_MSG_TYPE_COPY_SEND;
		kern_return_t ckr = ipc_right_copyin(
			space,
			port_name,
			entry,
			disp,
			IPC_OBJECT_COPYIN_FLAGS_ALLOW_IMMOVABLE_SEND |
			IPC_OBJECT_COPYIN_FLAGS_SOFT_FAIL_IMMOVABLE_SEND |
			IPC_OBJECT_COPYIN_FLAGS_DEADOK,
			&fd_object,
			&soright,
			&release_port,
			&assertcnt,
			0,
			NULL);
		if (IE_BITS_TYPE(entry->ie_bits) == MACH_PORT_TYPE_NONE) {
			ipc_entry_dealloc(space, port_name, entry);
		}
		is_write_unlock(space);
		if (release_port != IP_NULL) {
			ip_release(release_port);
		}
		if (ckr == KERN_SUCCESS && soright != IP_NULL) {
			ipc_notify_port_deleted(soright, port_name);
		}
		if (ckr != KERN_SUCCESS || !IP_VALID((ipc_port_t)fd_object)) {
			if (ckr == KERN_SUCCESS && IP_VALID((ipc_port_t)fd_object)) {
				ipc_port_release_send((ipc_port_t)fd_object);
			}
			if (copy_arena_id != 0) {
				dtape_copy_arena_slot_release_ptr(copy_arena, copy_arena_slot);
			}
			return KERN_NOT_SUPPORTED;
		}
		if (copy_arena_id != 0) {
			ipc_port_release_send((ipc_port_t)fd_object);
			*out_arena_id = copy_arena_id;
			*out_arena_slot = copy_arena_slot;
			*out_fd = -1;
			*out_fd_owned = 0;
			*out_deferred_port = NULL;
		} else {
			*out_fd = backing_fd;
			*out_fd_owned = 0;
			*out_deferred_port = (ipc_port_t)fd_object;
		}
		*out_file_offset = file_offset;
		*out_map_size = map_size;
		*out_within_page = within_page;
		*out_linux_prot = PROT_READ;
		*out_effective_max = VM_PROT_READ;
		return KERN_SUCCESS;
	}

	uint64_t page_size = dtape_cached_page_size();
	if ((reserved_addr & (page_size - 1)) != 0 || reserved_size == 0 || (reserved_size & (page_size - 1)) != 0 ||
	    !xsim_entry_mask_supported(mask, dtape_map_page_size(target_map)) || (reserved_addr & mask) != 0 ||
	    !(flags & VM_FLAGS_ANYWHERE) ||
	    (flags & ~(VM_FLAGS_ANYWHERE | VM_FLAGS_ALIAS_MASK | VM_FLAGS_RETURN_DATA_ADDR)) ||
	    inheritance != VM_INHERIT_SHARE) {
		return KERN_NOT_SUPPORTED;
	}

	ipc_object_t object = IO_NULL;
	if (ipc_object_copyin(task->xnu_task.itk_space, port_name, MACH_MSG_TYPE_COPY_SEND, &object, 0, NULL, 0) != KERN_SUCCESS) {
		return KERN_NOT_SUPPORTED;
	}
	ipc_port_t port = (ipc_port_t)object;
	if (!IP_VALID(port) || ip_kotype(port) != IKOT_NAMED_ENTRY) {
		if (IP_VALID(port)) {
			ipc_port_release_send(port);
		}
		return KERN_NOT_SUPPORTED;
	}

	vm_named_entry_t entry = (vm_named_entry_t)ip_get_kobject(port);
	if (!entry || entry->dtape_backing_fd < 0 || (copy && !entry->is_copy)) {
		ipc_port_release_send(port);
		return KERN_NOT_SUPPORTED;
	}

	if ((cur_protection | max_protection) & VM_PROT_IS_MASK) {
		if (!(cur_protection & VM_PROT_IS_MASK) || cur_protection != max_protection) {
			ipc_port_release_send(port);
			return KERN_NOT_SUPPORTED;
		}
		vm_prot_t requested = cur_protection & ~VM_PROT_IS_MASK;
		if (requested & ~VM_PROT_ALL) {
			ipc_port_release_send(port);
			return KERN_INVALID_ARGUMENT;
		}
		cur_protection = max_protection = requested & entry->protection;
	}
	if (initial_size == 0 || (cur_protection & ~VM_PROT_ALL) || (max_protection & ~VM_PROT_ALL) || (cur_protection & ~max_protection)) {
		ipc_port_release_send(port);
		return KERN_INVALID_ARGUMENT;
	}
	if ((entry->protection & max_protection) != max_protection || (entry->protection & cur_protection) != cur_protection) {
		ipc_port_release_send(port);
		return KERN_INVALID_RIGHT;
	}
	if (!(flags & VM_FLAGS_RETURN_DATA_ADDR) && (offset & (page_size - 1))) {
		ipc_port_release_send(port);
		return KERN_NOT_SUPPORTED;
	}

	uint64_t byte_offset = 0;
	struct xsim_entry_mapping mapping;
	if (__builtin_add_overflow(offset, (flags & VM_FLAGS_RETURN_DATA_ADDR) ? entry->data_offset : 0, &byte_offset) ||
	    !xsim_entry_mapping(byte_offset, initial_size, entry->size, dtape_map_page_size(target_map), page_size, &mapping)) {
		ipc_port_release_send(port);
		return KERN_INVALID_ARGUMENT;
	}
	uint64_t page_offset = mapping.offset;
	uint64_t within_page = mapping.within;
	uint64_t map_size = mapping.size;
	if (map_size == 0 || map_size > reserved_size || reserved_addr > UINT64_MAX - map_size) {
		ipc_port_release_send(port);
		return KERN_NOT_SUPPORTED;
	}

	dtape_named_vm_lock(target_map);
	bool has_named_overlap = (dtape_hooks->task_named_overlap && target_map->dtape_task)
		? dtape_hooks->task_named_overlap(target_map->dtape_task->context, reserved_addr, map_size)
		: dtape_named_overlap(target_map, reserved_addr, map_size);
	if (has_named_overlap) {
		dtape_named_vm_unlock(target_map);
		ipc_port_release_send(port);
		return KERN_NOT_SUPPORTED;
	}

	dtape_named_mapping_t* tracking = NULL;
	if (!dtape_hooks->task_named_add || !target_map->dtape_task) {
		tracking = calloc(1, sizeof(*tracking));
		if (!tracking) {
			dtape_named_vm_unlock(target_map);
			ipc_port_release_send(port);
			return KERN_RESOURCE_SHORTAGE;
		}
	}

	int fd = entry->dtape_backing_fd;
	uint64_t file_offset = entry->dtape_backing_offset + page_offset;
	int private_fd = -1;
	int temporary = -1;
	int send_fd = -1;
	int fd_owned = 0;
	void* deferred_port = NULL;
	if (entry->is_copy && copy && (max_protection & VM_PROT_WRITE)) {
		private_fd = dtape_named_copy_clone(fd, file_offset, map_size);
		if (private_fd < 0) {
			if (tracking) free(tracking);
			dtape_named_vm_unlock(target_map);
			ipc_port_release_send(port);
			return KERN_RESOURCE_SHORTAGE;
		}
		fd = private_fd;
		file_offset = 0;
	}
	if (!(max_protection & VM_PROT_WRITE) && !entry->dtape_ro_sealed &&
	    ((entry->protection & VM_PROT_WRITE) || (entry->is_copy && copy))) {
		if (private_fd >= 0) {
			temporary = dtape_reopen_descriptor_readonly(private_fd);
			close(private_fd);
			private_fd = -1;
			if (temporary < 0) {
				if (tracking) free(tracking);
				dtape_named_vm_unlock(target_map);
				ipc_port_release_send(port);
				return KERN_RESOURCE_SHORTAGE;
			}
			send_fd = temporary;
			fd_owned = 1;
		} else {
			int cached_ro = dtape_named_entry_cached_ro_fd(entry);
			if (cached_ro < 0) {
				if (tracking) free(tracking);
				dtape_named_vm_unlock(target_map);
				ipc_port_release_send(port);
				return KERN_RESOURCE_SHORTAGE;
			}
			send_fd = cached_ro;
			fd_owned = 0;
			deferred_port = port;
		}
	} else if (private_fd >= 0) {
		send_fd = private_fd;
		fd_owned = 1;
	} else {
		send_fd = fd;
		fd_owned = 0;
		deferred_port = port;
	}

	if (dtape_hooks->task_named_add && target_map->dtape_task) {
		dtape_hooks->task_named_add(target_map->dtape_task->context, reserved_addr, map_size, max_protection);
	} else {
		tracking->address = reserved_addr;
		tracking->size = map_size;
		tracking->maximum = max_protection;
		tracking->next = target_map->named_mappings;
		target_map->named_mappings = tracking;
	}
	if (!dtape_map_files_blocked && dtape_hooks->task_map_files_blocked && dtape_hooks->task_map_files_blocked()) {
		dtape_map_files_blocked = true;
	}
	if ((dtape_hooks->task_cache_registered_backing || dtape_map_files_blocked) &&
	    target_map->dtape_task && entry->dtape_backing_fd >= 0 && !(entry->is_copy && copy)) {
		uint32_t maj = entry->dtape_backing_dev_major;
		uint32_t min = entry->dtape_backing_dev_minor;
		uint64_t ino = entry->dtape_backing_inode;
		if (ino != 0) {
			bool cache_w = ((max_protection & VM_PROT_WRITE) != 0) && ((entry->protection & VM_PROT_WRITE) != 0);
			bool already_cached = dtape_hooks->task_has_registered_backing &&
				dtape_hooks->task_has_registered_backing(target_map->dtape_task->context, maj, min, ino, cache_w);
			if (!already_cached) {
				int cfd = cache_w ? fcntl(entry->dtape_backing_fd, DTAPE_F_DUPFD_CLOEXEC, 0)
				                  : ((entry->protection & VM_PROT_WRITE) ? dtape_reopen_descriptor_readonly(entry->dtape_backing_fd)
				                                                       : fcntl(entry->dtape_backing_fd, DTAPE_F_DUPFD_CLOEXEC, 0));
				if (cfd >= 0) {
					if (dtape_hooks->task_cache_registered_backing) {
						dtape_hooks->task_cache_registered_backing(target_map->dtape_task->context, maj, min, ino, cfd, cache_w);
					} else {
						dtape_backing_cache_put(target_map, maj, min, ino, cfd, cache_w);
					}
				}
			}
		}
	}

	dtape_named_vm_unlock(target_map);
	if (!deferred_port) {
		ipc_port_release_send(port);
	}

	*out_fd = send_fd;
	*out_file_offset = file_offset;
	*out_map_size = map_size;
	*out_within_page = within_page;
	*out_linux_prot = dtape_linux_protection(cur_protection);
	*out_effective_max = max_protection;
	*out_fd_owned = fd_owned;
	*out_deferred_port = deferred_port;
	return KERN_SUCCESS;
};

void dtape_finish_map_named_fast(
	void* deferred_port)
{
	if (deferred_port) {
		ipc_port_release_send((ipc_port_t)deferred_port);
	}
}

kern_return_t mach_vm_msync(vm_map_t map, mach_vm_offset_t address, mach_vm_size_t size, vm_sync_t sync_flags) {
	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	int linux_flags = 0;

	// TODO: give the Linux bits names/macros

	if (sync_flags & VM_SYNC_ASYNCHRONOUS) {
		linux_flags |= 1 << 0;
	}

	if (sync_flags & VM_SYNC_SYNCHRONOUS) {
		linux_flags |= 1 << 2;
	}

	if (sync_flags & VM_SYNC_INVALIDATE) {
		linux_flags |= 1 << 1;
	}

	if (!dtape_hooks->task_sync_memory(map->dtape_task->context, address, size, linux_flags)) {
		return KERN_FAILURE;
	}

	return KERN_SUCCESS;
};

kern_return_t mach_vm_page_info(vm_map_t map, mach_vm_address_t address, vm_page_info_flavor_t flavor, vm_page_info_t info, mach_msg_type_number_t* count) {
	if (map == VM_MAP_NULL) {
		// the port did not name a task whose memory the caller may look at
		return KERN_INVALID_ARGUMENT;
	}

	if (!count) {
		return KERN_INVALID_ARGUMENT;
	}

	// validate the request as XNU does, so unknown flavors keep their usual error
	switch (flavor) {
		case VM_PAGE_INFO_BASIC:
			// XNU also accepts one int less (the structure was once unpadded)
			if (*count != VM_PAGE_INFO_BASIC_COUNT && *count != VM_PAGE_INFO_BASIC_COUNT - 1) {
				return KERN_INVALID_ARGUMENT;
			}
			break;
		default:
			return KERN_INVALID_ARGUMENT;
	}

	// Page accounting is not implemented; let the caller handle unsupported queries.
	*count = 0;
	return KERN_NOT_SUPPORTED;
};

kern_return_t mach_vm_page_query(vm_map_t map, mach_vm_offset_t offset, int* disposition, int* ref_count) {
	return vm_map_page_query_internal(map, offset, disposition, ref_count);
};

kern_return_t mach_vm_page_range_query(vm_map_t map, mach_vm_offset_t address, mach_vm_size_t size, mach_vm_address_t dispositions_addr, mach_vm_size_t* dispositions_count) {
	// Page accounting is not implemented; let the caller handle unsupported queries.
	if (dispositions_count) *dispositions_count = 0;
	return KERN_NOT_SUPPORTED;
};

static kern_return_t mach_vm_protect_xsim_unlocked(vm_map_t map, mach_vm_offset_t start, mach_vm_size_t size, boolean_t set_maximum, vm_prot_t new_protection) {
	// we ignore `set_maximum`

	int prot = 0;

	uintptr_t end_memaddr = mach_vm_round_page(start + size);
	uintptr_t start_memaddr = mach_vm_trunc_page(start);
	size_t protect_size = end_memaddr - start_memaddr;

	if (new_protection & VM_PROT_READ) {
		prot |= PROT_READ;
	}
	if (new_protection & VM_PROT_WRITE) {
		prot |= PROT_WRITE;
	}
	if (new_protection & VM_PROT_EXECUTE) {
		prot |= PROT_EXEC;
	}

	int error = dtape_hooks->task_change_protection(map->dtape_task->context, start_memaddr, dtape_byte_count_to_page_count_round_up(protect_size), prot);
	if (error == 13 /* Linux EACCES */) {
		return KERN_PROTECTION_FAILURE;
	}
	if (error != 0) {
		return KERN_FAILURE;
	}

	return KERN_SUCCESS;
};
kern_return_t mach_vm_protect(vm_map_t map, mach_vm_offset_t start, mach_vm_size_t size, boolean_t set_maximum, vm_prot_t new_protection) {
 if (map == VM_MAP_NULL) return KERN_INVALID_ARGUMENT;
 dtape_named_vm_lock(map);
 if (map && map != kernel_map && dtape_hooks->task_named_check_protect && map->dtape_task) {
  int check_kr = dtape_hooks->task_named_check_protect(map->dtape_task->context, start, size, set_maximum != 0, (int)new_protection);
  if (check_kr != 0) {dtape_named_vm_unlock(map); return check_kr;}
 } else if (dtape_named_overlap(map, start, size)) {
  if (set_maximum) {dtape_named_vm_unlock(map); return KERN_NOT_SUPPORTED;}
  if (size > UINT64_MAX-start) {dtape_named_vm_unlock(map); return KERN_INVALID_ARGUMENT;}
  for (dtape_named_mapping_t* p = map->named_mappings; p; p = p->next)
   if (start < p->address + p->size && p->address < start + size && (new_protection & ~p->maximum)) {
    dtape_named_vm_unlock(map); return KERN_PROTECTION_FAILURE;
   }
 }
 kern_return_t result = mach_vm_protect_xsim_unlocked(map, start, size, set_maximum, new_protection);
 dtape_named_vm_unlock(map); return result;
};

kern_return_t mach_vm_purgable_control(vm_map_t map, mach_vm_offset_t address, vm_purgable_t control, int* state) {
	return KERN_NOT_SUPPORTED;
};

kern_return_t mach_vm_read_list(vm_map_t map, mach_vm_read_entry_t data_list, natural_t count) {
	// guest-reachable through MIG (also vm32 read_list). XNU's own body
	// (xnu://7195.141.2/osfmk/vm/vm_user.c) on our vm_map_copyin / vm_map_copyout.
	mach_msg_type_number_t i;
	kern_return_t error;
	vm_map_copy_t copy;

	if (map == VM_MAP_NULL || count > VM_MAP_ENTRY_MAX) {
		return KERN_INVALID_ARGUMENT;
	}

	error = KERN_SUCCESS;
	for (i = 0; i < count; i++) {
		vm_map_address_t map_addr = (vm_map_address_t)(data_list[i].address);
		vm_map_size_t map_size = (vm_map_size_t)(data_list[i].size);

		if (map_size != 0) {
			error = vm_map_copyin(map, map_addr, map_size, FALSE, &copy);
			if (KERN_SUCCESS == error) {
				error = vm_map_copyout(current_task()->map, &map_addr, copy);
				if (KERN_SUCCESS == error) {
					data_list[i].address = map_addr;
					continue;
				}
				vm_map_copy_discard(copy);
			}
		}
		data_list[i].address = (mach_vm_address_t)0;
		data_list[i].size = (mach_vm_size_t)0;
	}
	return error;
};

kern_return_t mach_vm_region(vm_map_t map, mach_vm_offset_t* address, mach_vm_size_t* size, vm_region_flavor_t flavor, vm_region_info_t info, mach_msg_type_number_t* count, mach_port_t* object_name) {
	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	switch (flavor) {
		case VM_REGION_BASIC_INFO:
		case VM_REGION_BASIC_INFO_64: {
			kern_return_t kr = KERN_FAILURE;
			dtape_memory_region_info_t region_info;

			uintptr_t addr_to_check = *address;

			if (!dtape_hooks->task_get_memory_region_info(map->dtape_task->context, addr_to_check, &region_info)) {
				addr_to_check = dtape_hooks->task_get_next_region(map->dtape_task->context, addr_to_check);
				if (addr_to_check == 0) {
					kr = KERN_NO_SPACE;
					goto region_info_out;
				}
				if (!dtape_hooks->task_get_memory_region_info(map->dtape_task->context, addr_to_check, &region_info)) {
					kr = KERN_FAILURE;
					goto region_info_out;
				}
			}

			*address = region_info.start_address;
			*size = region_info.page_count * sysconf(_SC_PAGESIZE);

			if (flavor == VM_REGION_BASIC_INFO_64) {
				vm_region_basic_info_64_t out = (vm_region_basic_info_64_t)info;

				if (*count < VM_REGION_BASIC_INFO_COUNT_64) {
					kr = KERN_INVALID_ARGUMENT;
					goto region_info_out;
				}
				*count = VM_REGION_BASIC_INFO_COUNT_64;

				out->protection = 0;

				if (region_info.protection & dtape_memory_protection_read)
					out->protection |= VM_PROT_READ;
				if (region_info.protection & dtape_memory_protection_write)
					out->protection |= VM_PROT_WRITE;
				// This is a special hack for LLDB. For processes started as suspended, with two RX segments.
				// However, in order to avoid failures, they are actually mapped as RWX and are to be changed to RX later by dyld.
				if (region_info.protection & dtape_memory_protection_execute)
					//out->protection |= VM_PROT_EXECUTE;
					out->protection = VM_PROT_EXECUTE | VM_PROT_READ;

				out->offset = region_info.map_offset;
				out->shared = region_info.shared;
				out->behavior = VM_BEHAVIOR_DEFAULT;
				out->user_wired_count = 0;
				out->inheritance = 0;
				out->max_protection = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;
				out->reserved = FALSE;
			} else {
				vm_region_basic_info_t out = (vm_region_basic_info_t)info;

				if (*count < VM_REGION_BASIC_INFO_COUNT) {
					kr = KERN_INVALID_ARGUMENT;
					goto region_info_out;
				}
				*count = VM_REGION_BASIC_INFO_COUNT;

				out->protection = 0;

				if (region_info.protection & dtape_memory_protection_read)
					out->protection |= VM_PROT_READ;
				if (region_info.protection & dtape_memory_protection_write)
					out->protection |= VM_PROT_WRITE;
				// This is a special hack for LLDB. For processes started as suspended, with two RX segments.
				// However, in order to avoid failures, they are actually mapped as RWX and are to be changed to RX later by dyld.
				if (region_info.protection & dtape_memory_protection_execute)
					//out->protection |= VM_PROT_EXECUTE;
					out->protection = VM_PROT_EXECUTE | VM_PROT_READ;

				out->offset = region_info.map_offset;
				out->shared = region_info.shared;
				out->behavior = VM_BEHAVIOR_DEFAULT;
				out->user_wired_count = 0;
				out->inheritance = 0;
				out->max_protection = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;
				out->reserved = FALSE;
			}

			kr = KERN_SUCCESS;

region_info_out:
			if (object_name)
				*object_name = IP_NULL;

			return kr;
		};
		default:
			// XNU answers this for an unknown flavor.
			dtape_stub_safe("Unimplemented flavor");
			return KERN_INVALID_ARGUMENT;
	}
};

kern_return_t mach_vm_region_recurse(vm_map_t map, mach_vm_address_t* address, mach_vm_size_t* size, uint32_t* depth, vm_region_recurse_info_t info, mach_msg_type_number_t* infoCnt) {
	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	kern_return_t kr = KERN_FAILURE;
	dtape_memory_region_info_t region_info;

	if (depth != NULL) {
		*depth = 0;
	}

	uintptr_t addr_to_check = *address;

	if (!dtape_hooks->task_get_memory_region_info(map->dtape_task->context, addr_to_check, &region_info)) {
		addr_to_check = dtape_hooks->task_get_next_region(map->dtape_task->context, addr_to_check);
		if (addr_to_check == 0) {
			kr = KERN_NO_SPACE;
			goto out;
		}
		if (!dtape_hooks->task_get_memory_region_info(map->dtape_task->context, addr_to_check, &region_info)) {
			kr = KERN_FAILURE;
			goto out;
		}
	}

	*address = region_info.start_address;
	*size = region_info.page_count * sysconf(_SC_PAGESIZE);

	if (*infoCnt == VM_REGION_SUBMAP_SHORT_INFO_COUNT_64) {
		vm_region_submap_info_64_t out = (vm_region_submap_info_64_t)info;

		memset(out, 0, sizeof(*out));

		if (region_info.protection & dtape_memory_protection_read) {
			out->protection |= VM_PROT_READ;
		}
		if (region_info.protection & dtape_memory_protection_write) {
			out->protection |= VM_PROT_WRITE;
		}
		if (region_info.protection & dtape_memory_protection_execute) {
			out->protection |= VM_PROT_EXECUTE;
		}

		out->offset = region_info.map_offset;
		out->share_mode = region_info.shared ? SM_SHARED : SM_PRIVATE;
		out->max_protection = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;
	} else {
		// in the LKM, only VM_REGION_SUBMAP_SHORT_INFO_COUNT_64 was implemented and everything was fine,
		// so it's fine to return KERN_INVALID_ARGUMENT here; log a message just in case, though.
		dtape_stub_safe("unsupported structure size");
		kr = KERN_INVALID_ARGUMENT;
	}

	kr = KERN_SUCCESS;

out:
	return kr;
};

#include "vm_remap.h"

kern_return_t mach_vm_remap_external(vm_map_t target_map, mach_vm_offset_t* address, mach_vm_size_t size, mach_vm_offset_t mask, int flags, vm_map_t src_map, mach_vm_offset_t memory_address, boolean_t copy, vm_prot_t* cur_protection, vm_prot_t* max_protection, vm_inherit_t inheritance) {
 if (!target_map || !src_map || !address || !cur_protection || !max_protection) return KERN_INVALID_ARGUMENT;
 vm_map_t first = (uintptr_t)target_map < (uintptr_t)src_map ? target_map : src_map;
 vm_map_t second = first == target_map ? src_map : target_map;
 dtape_named_vm_lock(first);
 if (second != first) dtape_named_vm_lock(second);
 kern_return_t result;
 if (dtape_named_overlap(src_map, memory_address, size) || (!(flags & VM_FLAGS_ANYWHERE) && dtape_named_overlap(target_map, *address, size))) result = KERN_NOT_SUPPORTED;
 else result = mach_vm_remap_external_xsim_unlocked(target_map, address, size, mask, flags, src_map, memory_address, copy, cur_protection, max_protection, inheritance);
 if (second != first) dtape_named_vm_unlock(second);
 dtape_named_vm_unlock(first); return result;
};

// Code copied from xnu/osfmk/vm/vm_user.c
kern_return_t mach_vm_remap_new_external(vm_map_t target_map, mach_vm_offset_t* address, mach_vm_size_t size, mach_vm_offset_t mask, int flags, mach_port_t src_tport, mach_vm_offset_t memory_address, boolean_t copy, vm_prot_t* cur_protection, vm_prot_t* max_protection, vm_inherit_t inheritance) {
	vm_tag_t tag;

	flags |= VM_FLAGS_RETURN_DATA_ADDR;
	VM_GET_FLAGS_ALIAS(flags, tag);

	/* filter out any kernel-only flags */
	if (flags & ~VM_FLAGS_USER_REMAP) {
		return KERN_INVALID_ARGUMENT;
	}

	if (target_map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	if ((*cur_protection & ~VM_PROT_ALL) ||
	    (*max_protection & ~VM_PROT_ALL) ||
	    (*cur_protection & *max_protection) != *cur_protection) {
		return KERN_INVALID_ARGUMENT;
	}
	if ((*max_protection & (VM_PROT_WRITE | VM_PROT_EXECUTE)) ==
	    (VM_PROT_WRITE | VM_PROT_EXECUTE)) {
		/*
		 * XXX FBDP TODO
		 * enforce target's "wx" policies
		 */
		return KERN_PROTECTION_FAILURE;
	}

	/* This API takes protection inputs, unlike legacy remap. */
	return KERN_NOT_SUPPORTED;
};

kern_return_t mach_vm_wire_external(host_priv_t host_priv, vm_map_t map, mach_vm_offset_t start, mach_vm_size_t size, vm_prot_t access) {
	// guest-reachable through MIG.
	// Nothing is paged out of a guest's processes in a way they could notice, so wiring is accepted (as
	// vm_map_wire_kernel and vm32__task_wire here) after XNU's checks.
	if (host_priv == HOST_PRIV_NULL) {
		return KERN_INVALID_HOST;
	}
	if (map == VM_MAP_NULL || (access & ~VM_PROT_ALL) != 0 || start + size < start) {
		return KERN_INVALID_ARGUMENT;
	}
	return KERN_SUCCESS;
};

kern_return_t mach_zone_force_gc(host_t host) {
	// guest-reachable through MIG.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	return KERN_SUCCESS;
};

kern_return_t mach_zone_get_btlog_records(host_priv_t host, mach_zone_name_t name, zone_btrecord_array_t* recsp, mach_msg_type_number_t* recsCntp) {
	dtape_stub_safe();
	return KERN_FAILURE;
};

kern_return_t mach_zone_get_zlog_zones(host_priv_t host, mach_zone_name_array_t* namesp, mach_msg_type_number_t* namesCntp) {
	dtape_stub_safe();
	return KERN_FAILURE;
};

kern_return_t mach_zone_info(host_priv_t host, mach_zone_name_array_t* namesp, mach_msg_type_number_t* namesCntp, mach_zone_info_array_t* infop, mach_msg_type_number_t* infoCntp) {
	// guest-reachable through MIG.
	// No zone allocator to describe.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	return KERN_FAILURE;
};

kern_return_t mach_zone_info_for_largest_zone(host_priv_t host, mach_zone_name_t* namep, mach_zone_info_t* infop) {
	// guest-reachable through MIG.
	// No zone allocator to describe.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	return KERN_FAILURE;
};

kern_return_t mach_zone_info_for_zone(host_priv_t host, mach_zone_name_t name, mach_zone_info_t* infop) {
	// guest-reachable through MIG.
	// No zone allocator to describe.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	return KERN_FAILURE;
};

kern_return_t vm_map_page_query_internal(vm_map_t target_map, vm_map_offset_t offset, int* disposition, int* ref_count) {
	// Page accounting is not implemented; let the caller handle unsupported queries.
	if (disposition) *disposition = 0;
	if (ref_count) *ref_count = 0;
	return KERN_NOT_SUPPORTED;
};

kern_return_t vm_map_purgable_control(vm_map_t map, vm_map_offset_t address, vm_purgable_t control, int* state) {
	// reached from vm32 purgable_control (MIG). Same answer as mach_vm_purgable_control().
	return mach_vm_purgable_control(map, address, control, state);
};

kern_return_t vm_map_region(vm_map_t map, vm_map_offset_t* address, vm_map_size_t* size, vm_region_flavor_t flavor, vm_region_info_t info, mach_msg_type_number_t* count, mach_port_t* object_name) {
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t vm_map_region_recurse_64(vm_map_t map, vm_map_offset_t* address, vm_map_size_t* size, natural_t* nesting_depth, vm_region_submap_info_64_t submap_info, mach_msg_type_number_t* count) {
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t vm_map_unwire(vm_map_t map, vm_map_offset_t start, vm_map_offset_t end, boolean_t user_wire) {
	dtape_stub_safe();
	return KERN_SUCCESS;
};

kern_return_t vm_map_wire_kernel(vm_map_t map, vm_map_offset_t start, vm_map_offset_t end, vm_prot_t caller_prot, vm_tag_t tag, boolean_t user_wire) {
	dtape_stub_safe();
	return KERN_SUCCESS;
};

kern_return_t vm32__task_wire(vm_map_t map, boolean_t must_wire) {
	dtape_stub_safe();
	return KERN_SUCCESS;
};

kern_return_t vm32__map_exec_lockdown(vm_map_t map) {
	// guest-reachable through MIG.
	// Nothing to lock down: accepted, as XNU does for a valid map.
	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	return KERN_SUCCESS;
};

// <copied from="xnu://7195.141.2/osfmk/vm/vm_user.c">

/*
 *	mach_vm_allocate allocates "zero fill" memory in the specfied
 *	map.
 */
kern_return_t
mach_vm_allocate_external(
	vm_map_t                map,
	mach_vm_offset_t        *addr,
	mach_vm_size_t  size,
	int                     flags)
{
	vm_tag_t tag;

	VM_GET_FLAGS_ALIAS(flags, tag);
	return mach_vm_allocate_kernel(map, addr, size, flags, tag);
}

/*
 *	vm_wire -
 *	Specify that the range of the virtual address space
 *	of the target task must not cause page faults for
 *	the indicated accesses.
 *
 *	[ To unwire the pages, specify VM_PROT_NONE. ]
 */
kern_return_t
vm_wire(
	host_priv_t             host_priv,
	vm_map_t                map,
	vm_offset_t             start,
	vm_size_t               size,
	vm_prot_t               access)
{
	kern_return_t           rc;

	if (host_priv == HOST_PRIV_NULL) {
		return KERN_INVALID_HOST;
	}

	if (map == VM_MAP_NULL) {
		return KERN_INVALID_TASK;
	}

	if ((access & ~VM_PROT_ALL) || (start + size < start)) {
		return KERN_INVALID_ARGUMENT;
	}

	if (size == 0) {
		rc = KERN_SUCCESS;
	} else if (access != VM_PROT_NONE) {
		rc = vm_map_wire_kernel(map,
		    vm_map_trunc_page(start,
		    VM_MAP_PAGE_MASK(map)),
		    vm_map_round_page(start + size,
		    VM_MAP_PAGE_MASK(map)),
		    access, VM_KERN_MEMORY_OSFMK,
		    TRUE);
	} else {
		rc = vm_map_unwire(map,
		    vm_map_trunc_page(start,
		    VM_MAP_PAGE_MASK(map)),
		    vm_map_round_page(start + size,
		    VM_MAP_PAGE_MASK(map)),
		    TRUE);
	}
	return rc;
}

/*
 *	mach_vm_deallocate -
 *	deallocates the specified range of addresses in the
 *	specified address map.
 */
kern_return_t
mach_vm_deallocate(
	vm_map_t                map,
	mach_vm_offset_t        start,
	mach_vm_size_t  size)
{
	if ((map == VM_MAP_NULL) || (start + size < start)) {
		return KERN_INVALID_ARGUMENT;
	}

	if (size == (mach_vm_offset_t) 0) {
		return KERN_SUCCESS;
	}

	return vm_map_remove(map,
	           vm_map_trunc_page(start,
	           VM_MAP_PAGE_MASK(map)),
	           vm_map_round_page(start + size,
	           VM_MAP_PAGE_MASK(map)),
	           VM_MAP_REMOVE_NO_FLAGS);
}

/*
 * mach_vm_copy -
 * Overwrite one range of the specified map with the contents of
 * another range within that same map (i.e. both address ranges
 * are "over there").
 */
#define DTAPE_VM_COPY_CHUNK (2u * 1024u * 1024u)
#define DTAPE_VM_COPY_FAST_MAX (16u * 1024u * 1024u)
#define DTAPE_VM_COPY_SLOTS 4u

struct dtape_vm_copy_slot {
	void* buf;
	volatile int in_use;
};

static struct dtape_vm_copy_slot dtape_vm_copy_slots[DTAPE_VM_COPY_SLOTS];

static int dtape_vm_copy_acquire(void** buf_out) {
	for (;;) {
		for (unsigned i = 0; i < DTAPE_VM_COPY_SLOTS; ++i) {
			if (!__atomic_test_and_set(&dtape_vm_copy_slots[i].in_use, __ATOMIC_ACQUIRE)) {
				if (dtape_vm_copy_slots[i].buf == NULL) {
					void* p = malloc(DTAPE_VM_COPY_CHUNK);
					if (p == NULL) {
						__atomic_clear(&dtape_vm_copy_slots[i].in_use, __ATOMIC_RELEASE);
						return -1;
					}
					dtape_vm_copy_slots[i].buf = p;
				}
				*buf_out = dtape_vm_copy_slots[i].buf;
				return (int)i;
			}
		}
#if defined(__x86_64__) || defined(__i386__)
		__builtin_ia32_pause();
#endif
	}
}

static void dtape_vm_copy_release(int slot) {
	if (slot >= 0 && (unsigned)slot < DTAPE_VM_COPY_SLOTS) {
		__atomic_clear(&dtape_vm_copy_slots[slot].in_use, __ATOMIC_RELEASE);
	}
}

#include "large-copy.h"

struct dtape_large_copy_source {
	vm_map_t map;
	uint64_t address;
};

static bool dtape_large_copy_read(void* context, uint64_t offset, void* to, size_t length) {
	const struct dtape_large_copy_source* source = context;
	return copyinmap(source->map, source->address + offset, to, length) == KERN_SUCCESS;
};

// Puts shared memory with the same content in place of the destination, instead of a copy (see large-copy.h).
// False when the memory should be copied; the destination has not changed then.
static bool dtape_vm_copy_shared(vm_map_t map, mach_vm_address_t source_address, mach_vm_size_t size, mach_vm_address_t dest_address) {
	const uint64_t page_size = sysconf(_SC_PAGESIZE);
	dtape_memory_region_info_t region;

	if (size < DTAPE_LARGE_COPY_MIN || size > DTAPE_LARGE_COPY_MAX || map != current_map() || map == kernel_map ||
	    ((size | dest_address) & (page_size - 1)) != 0) {
		return false;
	}

	// only plain memory of the program: a write to a file or to shared memory has to go there
	if (!dtape_hooks->task_get_memory_region_info(map->dtape_task->context, dest_address, &region) || region.shared ||
	    region.inode != 0 || region.protection != (dtape_memory_protection_read | dtape_memory_protection_write) ||
	    dest_address < region.start_address || size > region.page_count * page_size ||
	    dest_address - region.start_address > region.page_count * page_size - size) {
		return false;
	}

	void* piece = NULL;
	int slot = dtape_vm_copy_acquire(&piece);
	if (slot < 0) {
		return false;
	}
	struct dtape_large_copy_source source = { map, source_address };
	dtape_large_copy_t* large = dtape_large_copy_find(size, piece, dtape_large_copy_read, &source);
	dtape_vm_copy_release(slot);
	if (large == NULL) {
		return false;
	}

	uintptr_t mapped = dtape_hooks->task_map_file(map->dtape_task->context, large->fd, size / page_size, PROT_READ | PROT_WRITE,
		dest_address, 0, dtape_memory_flag_fixed | dtape_memory_flag_overwrite | dtape_memory_flag_private);
	dtape_large_copy_release(large);
	return mapped == dest_address;
};

kern_return_t
mach_vm_copy(
	vm_map_t                map,
	mach_vm_address_t       source_address,
	mach_vm_size_t  size,
	mach_vm_address_t       dest_address)
{
	vm_map_copy_t copy;
	kern_return_t kr;

	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	if (size == 0) {
		return KERN_SUCCESS;
	}

	if (size <= DTAPE_VM_COPY_FAST_MAX) {
		if (dest_address == source_address) {
			return KERN_SUCCESS;
		}
		if (dtape_vm_copy_shared(map, source_address, size, dest_address)) {
			return KERN_SUCCESS;
		}
		void* bounce = NULL;
		int slot = dtape_vm_copy_acquire(&bounce);
		if (slot >= 0 && bounce != NULL) {
			const int reverse = (dest_address > source_address) &&
				((dest_address - source_address) < size);
			kr = KERN_SUCCESS;
			if (!reverse) {
				mach_vm_size_t offset = 0;
				while (offset < size) {
					mach_vm_size_t remaining = size - offset;
					vm_size_t chunk = (remaining > DTAPE_VM_COPY_CHUNK)
						? (vm_size_t)DTAPE_VM_COPY_CHUNK
						: (vm_size_t)remaining;
					kr = copyinmap(map, (vm_map_offset_t)(source_address + offset), bounce, chunk);
					if (kr != KERN_SUCCESS) {
						break;
					}
					if (copyoutmap(map, bounce, (vm_map_address_t)(dest_address + offset), chunk) != KERN_SUCCESS) {
						kr = KERN_INVALID_ADDRESS;
						break;
					}
					offset += chunk;
				}
			} else {
				mach_vm_size_t remaining = size;
				while (remaining > 0) {
					vm_size_t chunk = (remaining > DTAPE_VM_COPY_CHUNK)
						? (vm_size_t)DTAPE_VM_COPY_CHUNK
						: (vm_size_t)remaining;
					mach_vm_size_t offset = remaining - chunk;
					kr = copyinmap(map, (vm_map_offset_t)(source_address + offset), bounce, chunk);
					if (kr != KERN_SUCCESS) {
						break;
					}
					if (copyoutmap(map, bounce, (vm_map_address_t)(dest_address + offset), chunk) != KERN_SUCCESS) {
						kr = KERN_INVALID_ADDRESS;
						break;
					}
					remaining = offset;
				}
			}
			dtape_vm_copy_release(slot);
			return kr;
		}
	}

	kr = vm_map_copyin(map, (vm_map_address_t)source_address,
	    (vm_map_size_t)size, FALSE, &copy);

	if (KERN_SUCCESS == kr) {
		if (copy) {
			assertf(copy->size == (vm_map_size_t) size, "Req size: 0x%llx, Copy size: 0x%llx\n", (uint64_t) size, (uint64_t) copy->size);
		}

		kr = vm_map_copy_overwrite(map,
		    (vm_map_address_t)dest_address,
		    copy, (vm_map_size_t) size, FALSE /* interruptible XXX */);

		if (KERN_SUCCESS != kr) {
			vm_map_copy_discard(copy);
		}
	}
	return kr;
}

/*
 * mach_vm_read -
 * Read/copy a range from one address space and return it to the caller.
 *
 * It is assumed that the address for the returned memory is selected by
 * the IPC implementation as part of receiving the reply to this call.
 * If IPC isn't used, the caller must deal with the vm_map_copy_t object
 * that gets returned.
 *
 * JMM - because of mach_msg_type_number_t, this call is limited to a
 * single 4GB region at this time.
 *
 */
kern_return_t
mach_vm_read(
	vm_map_t                map,
	mach_vm_address_t       addr,
	mach_vm_size_t  size,
	pointer_t               *data,
	mach_msg_type_number_t  *data_size)
{
	kern_return_t   error;
	vm_map_copy_t   ipc_address;

	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	if ((mach_msg_type_number_t) size != size) {
		return KERN_INVALID_ARGUMENT;
	}

	error = vm_map_copyin(map,
	    (vm_map_address_t)addr,
	    (vm_map_size_t)size,
	    FALSE,              /* src_destroy */
	    &ipc_address);

	if (KERN_SUCCESS == error) {
		*data = (pointer_t) ipc_address;
		*data_size = (mach_msg_type_number_t) size;
		assert(*data_size == size);
	}
	return error;
}

/*
 * mach_vm_read_overwrite -
 * Overwrite a range of the current map with data from the specified
 * map/address range.
 *
 * In making an assumption that the current thread is local, it is
 * no longer cluster-safe without a fully supportive local proxy
 * thread/task (but we don't support cluster's anymore so this is moot).
 */

kern_return_t
mach_vm_read_overwrite(
	vm_map_t                map,
	mach_vm_address_t       address,
	mach_vm_size_t  size,
	mach_vm_address_t       data,
	mach_vm_size_t  *data_size)
{
	kern_return_t   error;
	vm_map_copy_t   copy;

	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	error = vm_map_copyin(map, (vm_map_address_t)address,
	    (vm_map_size_t)size, FALSE, &copy);

	if (KERN_SUCCESS == error) {
		if (copy) {
			assertf(copy->size == (vm_map_size_t) size, "Req size: 0x%llx, Copy size: 0x%llx\n", (uint64_t) size, (uint64_t) copy->size);
		}

		error = vm_map_copy_overwrite(current_thread()->map,
		    (vm_map_address_t)data,
		    copy, (vm_map_size_t) size, FALSE);
		if (KERN_SUCCESS == error) {
			*data_size = size;
			return error;
		}
		vm_map_copy_discard(copy);
	}
	return error;
}

/*
 * mach_vm_write -
 * Overwrite the specified address range with the data provided
 * (from the current map).
 */
kern_return_t
mach_vm_write(
	vm_map_t                        map,
	mach_vm_address_t               address,
	pointer_t                       data,
	mach_msg_type_number_t          size)
{
	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	return vm_map_copy_overwrite(map, (vm_map_address_t)address,
	           (vm_map_copy_t) data, size, FALSE /* interruptible XXX */);
}

/*
 * mach_destroy_memory_entry:
 *
 * Drops a reference on a memory entry and destroys the memory entry if
 * there are no more references on it.
 * NOTE: This routine should not be called to destroy a memory entry from the
 * kernel, as it will not release the Mach port associated with the memory
 * entry.  The proper way to destroy a memory entry in the kernel is to
 * call mach_memort_entry_port_release() to release the kernel's send-right on
 * the memory entry's port.  When the last send right is released, the memory
 * entry will be destroyed via ipc_kobject_destroy().
 */
void
mach_destroy_memory_entry(
	ipc_port_t      port)
{
	vm_named_entry_t        named_entry;
#if MACH_ASSERT
	assert(ip_kotype(port) == IKOT_NAMED_ENTRY);
#endif /* MACH_ASSERT */
	named_entry = (vm_named_entry_t) ip_get_kobject(port);

	named_entry_lock(named_entry);
	named_entry->ref_count -= 1;

	if (named_entry->ref_count == 0) {
		if (named_entry->is_sub_map) {
			vm_map_deallocate(named_entry->backing.map);
		} else if (named_entry->is_copy) {
			if (named_entry->backing.copy != VM_MAP_COPY_NULL) vm_map_copy_discard(named_entry->backing.copy);
		} else if (named_entry->is_object) {
#ifndef __DARLING__
			assert(named_entry->backing.copy->cpy_hdr.nentries == 1);
#endif // __DARLING__
			vm_map_copy_discard(named_entry->backing.copy);
		} else {
			assert(named_entry->backing.copy == VM_MAP_COPY_NULL);
		}

#ifdef __DARLING__
		dtape_copy_arena_t* copy_arena = (dtape_copy_arena_t*)named_entry->dtape_copy_arena;
		uint32_t copy_arena_slot = named_entry->dtape_copy_arena_slot;
		named_entry->dtape_copy_arena = NULL;
		if (named_entry->dtape_ro_fd >= 0) {
			close(named_entry->dtape_ro_fd);
			named_entry->dtape_ro_fd = -1;
		}
		if (named_entry->dtape_backing_fd >= 0) {
			if (named_entry->dtape_owns_backing_fd) {
				close(named_entry->dtape_backing_fd);
			}
			named_entry->dtape_backing_fd = -1;
		}
#endif // __DARLING__

		named_entry_unlock(named_entry);
		named_entry_lock_destroy(named_entry);
#ifdef __DARLING__
		if (copy_arena) {
			dtape_copy_arena_slot_release_ptr(copy_arena, copy_arena_slot);
		}
#endif

#if VM_NAMED_ENTRY_LIST
		lck_mtx_lock_spin(&vm_named_entry_list_lock_data);
		queue_remove(&vm_named_entry_list, named_entry,
		    vm_named_entry_t, named_entry_list);
		assert(vm_named_entry_count > 0);
		vm_named_entry_count--;
		lck_mtx_unlock(&vm_named_entry_list_lock_data);
#endif /* VM_NAMED_ENTRY_LIST */

		kfree(named_entry, sizeof(struct vm_named_entry));
	} else {
		named_entry_unlock(named_entry);
	}
}

// </copied>

// <copied from="xnu://7195.141.2/osfmk/vm/vm_map.c">

void
vm_map_read_deallocate(
	vm_map_read_t      map)
{
	vm_map_deallocate((vm_map_t)map);
}

/*
 *	Routine:	convert_port_entry_to_map
 *	Purpose:
 *		Convert from a port specifying an entry or a task
 *		to a map. Doesn't consume the port ref; produces a map ref,
 *		which may be null.  Unlike convert_port_to_map, the
 *		port may be task or a named entry backed.
 *	Conditions:
 *		Nothing locked.
 */


vm_map_t
convert_port_entry_to_map(
	ipc_port_t      port)
{
	vm_map_t map;
	vm_named_entry_t        named_entry;
	uint32_t        try_failed_count = 0;

	if (IP_VALID(port) && (ip_kotype(port) == IKOT_NAMED_ENTRY)) {
		while (TRUE) {
			ip_lock(port);
			if (ip_active(port) && (ip_kotype(port)
			    == IKOT_NAMED_ENTRY)) {
				named_entry =
				    (vm_named_entry_t) ip_get_kobject(port);
				if (!(lck_mtx_try_lock(&(named_entry)->Lock))) {
					ip_unlock(port);

					try_failed_count++;
					mutex_pause(try_failed_count);
					continue;
				}
				named_entry->ref_count++;
				lck_mtx_unlock(&(named_entry)->Lock);
				ip_unlock(port);
				if ((named_entry->is_sub_map) &&
				    (named_entry->protection
				    & VM_PROT_WRITE)) {
					map = named_entry->backing.map;
#ifndef __DARLING__
					if (map->pmap != PMAP_NULL) {
						if (map->pmap == kernel_pmap) {
							panic("userspace has access "
							    "to a kernel map %p", map);
						}
						pmap_require(map->pmap);
					}
#endif // __DARLING__
				} else {
					mach_destroy_memory_entry(port);
					return VM_MAP_NULL;
				}
				vm_map_reference(map);
				mach_destroy_memory_entry(port);
				break;
			} else {
				return VM_MAP_NULL;
			}
		}
	} else {
		map = convert_port_to_map(port);
	}

	return map;
}

// </copied>
