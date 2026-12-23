/* Linux delivery remains responsible for masks, pending bits and disposition.
 * A successful generation publishes once, even when standard signals coalesce.
 * XNU kern_sig.c:2124-2135,3254-3351 (xnu-12377.1.9).
 */
#ifndef XSIM_PROCESS_SIGNAL_HPP
#define XSIM_PROCESS_SIGNAL_HPP
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdint>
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
/* The signals the server sent to a process and whose handler has not run yet,
 * by Darwin number. A process in a PID namespace below the server's sees
 * sender 0 for them, and for signals from everybody else out there. */
class SentSignals {
    std::atomic<uint32_t> _signals{0};
    static uint32_t bit(int signal) { return signal > 0 && signal < 32 ? 1u << signal : 0; }
public:
    /* Before sending: the handler may run before the sender continues. */
    void add(int signal) { _signals.fetch_or(bit(signal)); }
    bool take(int signal) { return _signals.fetch_and(~bit(signal)) & bit(signal); }
};
inline bool signalNeedsHandlerPublication(int code, int signal, int sender, int server, SentSignals& sent) {
    if (code != SI_USER && code != SI_QUEUE) return false;
    if (sender != 0) return sender != server;
    return !sent.take(signal);
}
}
#endif
