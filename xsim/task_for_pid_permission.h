/* Who may control another process, as XNU's task_for_pid_posix_check()
 * decides it for pid_suspend() and pid_resume() (bsd/vm/vm_unix.c). */
#ifndef XSIM_TASK_FOR_PID_PERMISSION_H
#define XSIM_TASK_FOR_PID_PERMISSION_H
#include "xsim-credentials.h"
static inline int xsim_credentials_has_group(const struct xsim_credentials *cred, uint32_t gid)
{
    if (gid == cred->gid[XSIM_REAL_ID] || gid == cred->gid[XSIM_SAVED_ID]) return 1;
    for (uint32_t i = 0; i < cred->ngroups; ++i)
        if (cred->groups[i] == gid) return 1;
    return 0;
}
/* Returns whether subject may control target; self: it is the same process. */
static inline int xsim_task_for_pid_permitted(int self,
    const struct xsim_credentials *subject, const struct xsim_credentials *target)
{
    const uint32_t uid = subject->uid[XSIM_EFFECTIVE_ID];
    if ((subject->flags | target->flags) & XSIM_CRED_FORK_UNRESOLVED) return 0;
    if (!uid || self) return 1;
    for (unsigned i = 0; i < 3; ++i)
        if (target->uid[i] != uid) return 0;
    /* An unknown group list (no entries) cannot be shown to be a subset. */
    if (!target->ngroups) return 0;
    for (uint32_t i = 0; i < target->ngroups; ++i)
        if (!xsim_credentials_has_group(subject, target->groups[i])) return 0;
    return xsim_credentials_has_group(subject, target->gid[XSIM_REAL_ID]) &&
        xsim_credentials_has_group(subject, target->gid[XSIM_SAVED_ID]) &&
        !target->changed; /* P_SUGID */
}
#endif
