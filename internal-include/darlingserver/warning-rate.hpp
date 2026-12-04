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
             std::owner_less<void>> counts;
    uint64_t sweepTick = 0;
    size_t lastSweepSize = 0;

    void sweepExpiredLocked() {
        const std::weak_ptr<void> empty;
        for (auto it = counts.begin(); it != counts.end();) {
            bool server = !it->first.owner_before(empty) && !empty.owner_before(it->first);
            if (!server && it->first.expired()) {
                it = counts.erase(it);
            } else {
                ++it;
            }
        }
        lastSweepSize = counts.size();
    }
public:
    uint64_t count(const std::shared_ptr<void>& process, unsigned message) {
        std::lock_guard<std::mutex> guard(mutex);
        if ((++sweepTick & 1023) == 0 || counts.size() > lastSweepSize + 64) {
            sweepExpiredLocked();
        }
        auto it = counts.find(process);
        if (it == counts.end()) {
            it = counts.emplace(process, std::array<uint64_t,4>{}).first;
        }
        return ++it->second[message];
    }
    static bool emit(uint64_t count) { return count<=5 || count%10000==0; }
};
inline uint64_t xsim_warning_count(const std::shared_ptr<void>& process, unsigned message) {
    static XsimWarningRate rate;
    return rate.count(process,message);
}
