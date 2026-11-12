/* XNU xnu-12377.1.9 ipc_pset.c:611-668 validates an existing port and
 * inheritance chain before attaching a workloop knote. Missing rights,
 * ineligible rights and PORT_SYNC_LINK_ANY really are ENOENT. A valid live
 * chain still needs workloop turnstile support, so it remains ENOTSUP.
 * Never report a successful attachment without actually establishing one.
 */
#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/task.h>
#include <kern/ipc_kobject.h>
#include <ipc/ipc_entry.h>
#include <ipc/ipc_object.h>
#include <ipc/ipc_port.h>
#include <ipc/ipc_right.h>
#include <ipc/ipc_space.h>

int dtape_workloop_sync_ipc_validate(dtape_task_t* task, uint32_t name, uint64_t* state) {
 ipc_space_t space = task->xnu_task.itk_space;
 ipc_entry_t entry;
 *state = 0;
 if (!task->xnu_task.active) return -3;
 if (ipc_right_lookup_read(space, name, &entry) != KERN_SUCCESS) return -2;
 ipc_entry_bits_t bits = entry->ie_bits & MACH_PORT_TYPE_ALL_RIGHTS;
 *state = bits;
 if (!(bits & (MACH_PORT_TYPE_RECEIVE | MACH_PORT_TYPE_SEND | MACH_PORT_TYPE_SEND_ONCE))) {
  is_read_unlock(space);
  return -2;
 }
 ipc_port_t port = ip_object_to_port(entry->ie_object);
 ip_lock(port);
 is_read_unlock(space);
 *state |= ((uint64_t)port->ip_sync_link_state << 32) |
           ((uint64_t)port->ip_specialreply << 40) |
           ((uint64_t)!!ip_is_kobject(port) << 41);
 int eligible = (bits & MACH_PORT_TYPE_RECEIVE) ?
     (!port->ip_specialreply && !ip_is_kobject(port)) :
     ((bits & MACH_PORT_TYPE_SEND_ONCE) && port->ip_specialreply);
 int result = !ip_active(port) || !eligible || port->ip_sync_link_state == PORT_SYNC_LINK_ANY ? -2 : -45;
 ip_unlock(port);
 return result;
}
