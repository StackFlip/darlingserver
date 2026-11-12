#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>

// Separate counters for each message and process lifetime. Empty ownership is
// the server context (there is no client process to attribute). Never log while
// holding the mutex. The returned count is exact, including suppressed calls.
class XsimWarningRate {
    std::mutex mutex;
    std::map<std::weak_ptr<void>, std::array<uint64_t,4>,
             std::owner_less<std::weak_ptr<void>>> counts;
public:
    uint64_t count(const std::shared_ptr<void>& process, unsigned message) {
        std::lock_guard<std::mutex> guard(mutex);
        for (auto it=counts.begin(); it!=counts.end();) {
            std::weak_ptr<void> empty;
            bool server=!it->first.owner_before(empty)&&!empty.owner_before(it->first);
            if (!server && it->first.expired()) it=counts.erase(it); else ++it;
        }
        return ++counts[process][message];
    }
    static bool emit(uint64_t count) { return count<=5 || count%10000==0; }
};
inline uint64_t xsim_warning_count(const std::shared_ptr<void>& process, unsigned message) {
    static XsimWarningRate rate;
    return rate.count(process,message);
}
