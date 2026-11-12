/* Opt-in, finite diagnostic storage. It never supplies an authorization result.
 * Publish only after _sendReply returns and all Process/task locks are gone.
 * The file records reply submission, not proof that a client received it. */
#ifndef XSIM_SANDBOX_SUBJECT_TRACE_HPP
#define XSIM_SANDBOX_SUBJECT_TRACE_HPP
#include "xsim-credentials.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>

namespace XsimSandboxTrace {
enum Failure : uint64_t {
    Registration = 1, BeforeIdentity = 2, Payload = 4, Subject = 8,
    Policy = 16, AfterIdentity = 32
};
struct Record {
    uint64_t state, sequence, begin_ns, end_ns;
    uint64_t operation, request, policy_address, argument_address;
    uint64_t header_pid, header_tid, linux_pid, linux_tid;
    uint64_t process_start, thread_start, process_start_after, thread_start_after;
    uint64_t namespace_pid, namespace_tid, process_birth, sandbox_generation, sandbox_none;
    int64_t policy_status, payload_status, subject_status;
    uint64_t failures, selected, credential_version, subject_tid, subject_pid, task_generation;
    int64_t reply_code;
    uint64_t reply_value, reply_submitted;
    unsigned char payload[16];
    xsim_credentials subject, process;
};
struct Header {
    char magic[8];
    uint64_t version, header_size, record_size, capacity, ready;
    uint64_t server_pid, server_start, created_ns, attempted, completed, dropped;
};
static_assert(sizeof(uint64_t) == 8 && __atomic_always_lock_free(8, nullptr));
inline uint64_t clockNS() noexcept {
    timespec t{};
    return clock_gettime(CLOCK_MONOTONIC, &t) ? 0 : uint64_t(t.tv_sec)*1000000000 + t.tv_nsec;
}
// Fixed-size proc reads, no streams or unbounded lines. This runs outside locks.
inline bool procText(const char* path, char* out, size_t size) noexcept {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    ssize_t n = read(fd, out, size-1);
    close(fd);
    if (n <= 0 || size_t(n) == size-1) return false;
    out[n] = 0;
    return true;
}
inline bool startTicks(const char* path, uint64_t& out) noexcept {
    char text[4096];
    if (!procText(path, text, sizeof(text))) return false;
    char* end = strrchr(text, ')');
    if (!end || end[1] != ' ' || end[2] == 'Z' || end[2] == 'X') return false;
    char* word = end+2;
    for (int field=3; field<22; ++field) {
        word = strchr(word, ' ');
        if (!word) return false;
        ++word;
    }
    char* tail = nullptr;
    errno = 0;
    out = strtoull(word, &tail, 10);
    return !errno && tail != word && (*tail == ' ' || *tail == '\n') && out;
}
inline bool namespaceID(const char* text, const char* key, uint64_t& out) noexcept {
    const char* p = strstr(text, key);
    if (!p || (p != text && p[-1] != '\n')) return false;
    p += strlen(key);
    out = 0;
    while (*p == ' ' || *p == '\t') ++p;
    while (*p >= '0' && *p <= '9') {
        char* end = nullptr;
        errno = 0;
        out = strtoull(p, &end, 10);
        if (errno || p == end) return false;
        p = end;
        while (*p == ' ' || *p == '\t') ++p;
    }
    return out && (*p == '\n' || !*p);
}
inline bool identity(Record& r, bool after) noexcept {
    char path[128], status[4096];
    uint64_t ps=0, ts=0, np=0, nt=0;
    snprintf(path, sizeof(path), "/proc/%llu/stat", (unsigned long long)r.linux_pid);
    bool ok = startTicks(path, ps);
    snprintf(path, sizeof(path), "/proc/%llu/task/%llu/stat",
        (unsigned long long)r.linux_pid, (unsigned long long)r.linux_tid);
    ok = startTicks(path, ts) && ok;
    snprintf(path, sizeof(path), "/proc/%llu/task/%llu/status",
        (unsigned long long)r.linux_pid, (unsigned long long)r.linux_tid);
    ok = procText(path, status, sizeof(status)) && ok;
    if (ok) ok = namespaceID(status, "NStgid:", np) && namespaceID(status, "NSpid:", nt)
        && np == r.header_pid && nt == r.header_tid;
    if (after) {
        r.process_start_after=ps; r.thread_start_after=ts;
        ok = ok && ps == r.process_start && ts == r.thread_start;
    } else {
        r.process_start=ps; r.thread_start=ts; r.namespace_pid=np; r.namespace_tid=nt;
    }
    return ok;
}
class Storage {
    int initialization_error=0;
    int reported=0;
public:
    Header* header = nullptr;
    Storage() noexcept {
        const char* path = getenv("XSIM_SANDBOX_SUBJECT_TRACE");
        if (!path || !*path) return;
        uint64_t capacity=256;
        const char* limit = getenv("XSIM_SANDBOX_SUBJECT_LIMIT");
        if (limit) {
            char* end=nullptr; errno=0; capacity=strtoull(limit, &end, 10);
            if (errno || end == limit || *end || capacity < 1 || capacity > 1024) {
                report(EINVAL); return;
            }
        }
        // Never truncate or follow an existing path, including an earlier run.
        int fd = path[0] == '/' ? open(path, O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) : -1;
        if (fd < 0) { report(path[0] == '/' ? errno : EINVAL); return; }
        size_t bytes=sizeof(Header)+capacity*sizeof(Record);
        if (ftruncate(fd, bytes)) { int e=errno; close(fd); report(e); return; }
        void* mapping=mmap(nullptr, bytes, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
        int e=errno; close(fd);
        if (mapping == MAP_FAILED) { report(e); return; }
        header=static_cast<Header*>(mapping);
        memcpy(header->magic, "XSSB0078", 8);
        header->version=1; header->header_size=sizeof(Header); header->record_size=sizeof(Record);
        header->capacity=capacity; header->server_pid=getpid(); header->created_ns=clockNS();
        char pathbuf[80]; snprintf(pathbuf, sizeof(pathbuf), "/proc/%d/stat", getpid());
        if (!startTicks(pathbuf, header->server_start)) {
            report(EIO); munmap(mapping, bytes); header=nullptr; return;
        }
        __atomic_store_n(&header->ready, 1, __ATOMIC_RELEASE);
    }
    int takeError() noexcept {
        return initialization_error && !__atomic_exchange_n(&reported, 1, __ATOMIC_RELAXED)
            ? initialization_error : 0;
    }
    Record* reserve(uint64_t& sequence) noexcept {
        if (!header) return nullptr;
        uint64_t n=__atomic_fetch_add(&header->attempted, 1, __ATOMIC_RELAXED);
        sequence=n+1;
        if (n >= header->capacity) {
            __atomic_fetch_add(&header->dropped, 1, __ATOMIC_RELAXED);
            return nullptr;
        }
        auto slot=reinterpret_cast<Record*>(header+1)+n;
        __atomic_store_n(&slot->state, 1, __ATOMIC_RELEASE);
        return slot;
    }
private:
    void report(int error) noexcept { initialization_error=error; }
};
inline Storage& storage() noexcept { static Storage value; return value; }
class Transaction {
    Storage* store=nullptr;
    Record* slot=nullptr;
public:
    Record data{};
    Transaction(uint64_t operation, int request, uint64_t policy, uint64_t address,
        uint64_t hp, uint64_t ht, uint64_t pid, uint64_t tid) noexcept {
        if (operation != 0 || request != 12) return;
        store=&storage();
        slot=store->reserve(data.sequence);
        if (!slot) return;
        data.begin_ns=clockNS(); data.operation=operation; data.request=request;
        data.policy_address=policy; data.argument_address=address;
        data.header_pid=hp; data.header_tid=ht; data.linux_pid=pid; data.linux_tid=tid;
        data.subject_status=-3; data.payload_status=-1; data.policy_status=-1;
        if (!identity(data, false)) data.failures |= BeforeIdentity;
    }
    bool active() const noexcept { return slot; }
    int takeInitializationError() noexcept { return store ? store->takeError() : 0; }
    void replied(int code, uint64_t value) noexcept {
        data.reply_code=code; data.reply_value=value; data.reply_submitted=1;
    }
    ~Transaction() noexcept {
        if (!slot) return;
        if (!identity(data, true)) data.failures |= AfterIdentity;
        data.end_ns=clockNS();
        // State 1 exposes interrupted captures. State 2 publishes all fields.
        data.state=1;
        memcpy(reinterpret_cast<char*>(slot)+8, reinterpret_cast<char*>(&data)+8, sizeof(Record)-8);
        __atomic_store_n(&slot->state, 2, __ATOMIC_RELEASE);
        __atomic_fetch_add(&store->header->completed, 1, __ATOMIC_RELEASE);
    }
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;
};
}
#endif
