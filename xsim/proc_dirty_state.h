/* Process-lifetime dirty state. Caller serializes updates with termination.
 * XNU xnu-12377.1.9: proc_info.c:3347-3400;
 * kern_memorystatus.c:3361-3807. Errors here are Darwin errno values.
 * Defer flags are retained, but this does not implement jetsam/idle aging.
 */
#ifndef XSIM_PROC_DIRTY_STATE_H
#define XSIM_PROC_DIRTY_STATE_H
#include <stdint.h>
struct xsim_dirty_state {
    uint32_t flags;
    unsigned self_dirty, shutdown_dirty, terminated;
};
static inline int xsim_dirty_signal(const struct xsim_dirty_state *s)
{
    return (s->flags & 1) && !s->self_dirty && !s->shutdown_dirty ? 9 : 15;
}
/* Mutate a candidate copy; *signal requests real delivery before commit. */
static inline int xsim_dirty_control(struct xsim_dirty_state *s,
    unsigned operation, uint32_t arg, int self, int *signal)
{
    *signal = 0;
    switch (operation) {
    case 1: /* TRACK: cumulative flags, never a request to untrack. */
        if (s->terminated) return -16;
        if (arg & ~63U) return -45;
        if (((arg & (2|8)) && !(arg & 1)) ||
            ((arg & 4) && (arg & 16)) || ((arg & (4|16)) && !(arg & 2)))
            return -22;
        s->flags |= arg;
        if ((arg & 32) && xsim_dirty_signal(s) == 9) *signal = 9;
        return 0;
    case 2: { /* SET: self activity and parent's shutdown activity differ. */
        if (!(s->flags & 1)) return -22;
        if (arg && s->terminated) return -16;
        unsigned *dirty = self ? &s->self_dirty : &s->shutdown_dirty;
        if (*dirty == !!arg) return -37;
        const int was_dirty = s->self_dirty || s->shutdown_dirty;
        *dirty = !!arg;
        if (!arg && ((!self && !s->self_dirty) || (self && s->terminated))) {
            s->terminated = 1;
            *signal = 9;
        }
        if (was_dirty && !s->self_dirty && !s->shutdown_dirty && (s->flags & 32))
            *signal = 9;
        return 0;
    }
    case 3: /* GET deliberately reports self dirty, not shutdown dirty. */
        if (!(s->flags & 1)) return 0;
        return (s->flags & (1|2|8)) | (s->self_dirty ? 4 : 0);
    case 4: /* CLEAR clears launch/defer flags, not activity or tracking. */
        if (!(s->flags & 1) || !(arg & (4|8|16))) return -22;
        if (arg & ~(4U|8U|16U)) return -45;
        s->flags &= ~(arg & 8);
        if (arg & (4|16)) s->flags &= ~(4U|16U);
        return 0;
    default: return -45;
    }
}
#endif
