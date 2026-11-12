/* Read the actual active dtape task's audit generation. No status authority. */
#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/task.h>
#include <kern/task.h>
#include <stdint.h>
int xsim_startup_audit(void *opaque, uint32_t *pid, uint32_t *version)
{
    if (!opaque || !pid || !version) return 22;
    dtape_task_t *task = opaque;
    task_t xnu = &task->xnu_task;
    task_lock(xnu);
    int active = xnu->active;
    if (active) { *pid = xnu->audit_token.val[5]; *version = xnu->audit_token.val[7]; }
    task_unlock(xnu);
    return active && *pid && *version ? 0 : 3;
}
