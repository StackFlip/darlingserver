#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <darlingserver/port-batch.h>

struct port { bool held, active; void* ip_sq; };
typedef struct port* ipc_port_t;
struct entry { uint32_t ie_bits; ipc_port_t ie_object; };
typedef struct entry* ipc_entry_t;
struct space { bool is_lock_data; struct entry entries[4]; };
typedef struct space* ipc_space_t;
static struct space space;
static struct { ipc_space_t itk_space; } task = { &space };
static unsigned changes;
#define current_task() (&task)
#define IS_NULL NULL
#define MACH_PORT_TYPE_SEND (1U << 16)
#define MACH_PORT_UREFS_MAX 65535
#define IE_BITS_UREFS(bits) ((bits) & 65535)
#define ip_object_to_port(p) (p)
#define is_active(space) true
#define ip_active(p) ((p)->active)
static bool lck_spin_try_lock(bool* lock) {
	if (*lock) return false;
	return *lock = true;
}
#define ip_lock_try(port) lck_spin_try_lock(&(port)->held)
#define ip_unlock(p) ((p)->held = false)
#define is_write_unlock(space) ((space)->is_lock_data = false)
static ipc_entry_t ipc_entry_lookup(ipc_space_t s, uint32_t name) {
	assert(s->is_lock_data);
	return name < 4 ? &s->entries[name] : NULL;
}
static void ipc_entry_modified(ipc_space_t s, uint32_t name, ipc_entry_t entry) {
	assert(s->is_lock_data && &s->entries[name] == entry && entry->ie_object->held);
	++changes;
}
#include "ports.inc"

int main(void) {
	struct port first = {false,true,NULL}, last = {true,true,NULL};
	space.entries[1] = (struct entry){MACH_PORT_TYPE_SEND | 3, &first};
	space.entries[2] = (struct entry){MACH_PORT_TYPE_SEND | 2, &last};
	uint32_t names[] = {1,1,2};
	assert(!dtape_try_port_batch(names,3));
	assert(changes == 0 && !space.is_lock_data && !first.held && last.held);
	last.held = false;
	last.active = false;
	assert(!dtape_try_port_batch(names,3));
	assert(!first.held && !last.held && !changes);
	last.active = true;
	last.ip_sq = &last;
	assert(!dtape_try_port_batch(names,3) && !changes && !first.held && !last.held);
	last.ip_sq = NULL;
	assert(dtape_try_port_batch(names,3));
	assert(changes == 2 && IE_BITS_UREFS(space.entries[1].ie_bits) == 1 &&
		IE_BITS_UREFS(space.entries[2].ie_bits) == 1);
	assert(!dtape_try_port_batch(names,3) && changes == 2);
	assert(!first.held && !last.held && !space.is_lock_data);
	puts("PASS batch duplicate references, contention and teardown never partially commit");
}
