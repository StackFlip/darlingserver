/* Linux transport for XNU's BSD event-link traps, which Darling lacks.
 * Called by a private MIG routine in the existing mach_eventlink subsystem.
 */
#include <ipc/ipc_eventlink.h>
#include <kern/task.h>

kern_return_t xsim_mach_eventlink_trap(task_t task, uint32_t port,
    uint32_t operation, uint64_t wait_count, uint64_t signal_count,
    uint32_t options, uint32_t clock_id, uint64_t deadline, uint64_t *result) {
    if (task==TASK_NULL || task!=current_task()) {
        return KERN_INVALID_ARGUMENT;
    }
    switch (operation) {
    case 0:
        *result=mach_eventlink_signal_trap(port,signal_count);
        break;
    case 1:
        *result=mach_eventlink_wait_until_trap(port,wait_count,options,clock_id,deadline);
        break;
    case 2:
        *result=mach_eventlink_signal_wait_until_trap(port,wait_count,signal_count,
                                                    options,clock_id,deadline);
        break;
    default:
        return KERN_INVALID_ARGUMENT;
    }
    return KERN_SUCCESS;
}
