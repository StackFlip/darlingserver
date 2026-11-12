/* Narrow proc_info(7) backend. BSD errors and signals, not Linux errno.
 * XNU xnu-12377.1.9 kern_sig.c:301-378, proc_info.c:3423-3491.
 * The caller supplies the registered, lifetime-checked target and credentials.
 */
#ifndef XSIM_PROC_TERMINATE_BACKEND_H
#define XSIM_PROC_TERMINATE_BACKEND_H
#include "xsim-credentials.h"
static inline int xsim_terminate_permission(int pid, int self, int no_profile,
    const struct xsim_credentials *subject, const struct xsim_credentials *target)
{
    if (pid <= 0) return -22;
    if (self || pid == 1) return -1;
    if ((subject->flags | target->flags) & XSIM_CRED_FORK_UNRESOLVED) return -45;
    if (!no_profile) return -45;
    if (!subject->uid[XSIM_EFFECTIVE_ID]) return 0;
    for (unsigned i = 0; i < 2; ++i)
        if (subject->uid[i] == target->uid[XSIM_REAL_ID] ||
            subject->uid[i] == target->uid[XSIM_SAVED_ID]) return 0;
    return -1;
}
#endif
