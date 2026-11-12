/* Linux delivery remains responsible for masks, pending bits and disposition.
 * A successful generation publishes once, even when standard signals coalesce.
 * XNU kern_sig.c:2124-2135,3254-3351 (xnu-12377.1.9).
 */
#ifndef XSIM_PROCESS_SIGNAL_HPP
#define XSIM_PROCESS_SIGNAL_HPP
#include <cerrno>
#include <csignal>
#include <sys/syscall.h>
#include <unistd.h>
namespace Xsim {
inline int signalErrno(int error) {
    switch (error) {
    case ESRCH: return -3;
    case EPERM: case EACCES: return -1;
    case EMFILE: return -24;
    case ENFILE: return -23;
    case ENOMEM: return -12;
    case EINVAL: return -22;
    case ENOSYS: return -45;
    default: return -5;
    }
}
template<class Publish>
int sendProcessSignal(int pidfd, int bsdSignal, int linuxSignal, Publish publish) {
    if (syscall(SYS_pidfd_send_signal, pidfd, linuxSignal, nullptr, 0))
        return signalErrno(errno);
    if (bsdSignal) publish(bsdSignal);
    return 0;
}
inline bool signalNeedsHandlerPublication(int code, int sender, int server) {
    return (code == SI_USER || code == SI_QUEUE) && sender != server;
}
}
#endif
