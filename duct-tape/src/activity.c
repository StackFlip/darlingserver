/* Route the missing user trap to the authentic pinned XNU activity allocator.
 * Range allocation stays in the server-wide atomic counter. XNU validates the
 * count and copies the result into the actual calling task's address space. */
#include <kern/task.h>
#include <mach/mach_traps.h>

kern_return_t xsim_mach_activity_ids(task_t task, uint32_t target,
    int32_t count, uint64_t activity_id)
{
    if (task==TASK_NULL || task!=current_task()) return KERN_INVALID_ARGUMENT;
    struct mach_generate_activity_id_args arguments={
        .target=target,.count=count,.activity_id=activity_id,
    };
    return mach_generate_activity_id(&arguments);
}
