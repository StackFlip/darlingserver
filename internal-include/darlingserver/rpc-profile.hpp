#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>

namespace DarlingServer {
	// One trace per admitted call, independent of fiber suspension or migration.
	struct RpcProfile {
		struct Stage {
			std::atomic<uint64_t> count{0}, ns{0};
			void add(uint64_t elapsed) {
				ns.fetch_add(elapsed, std::memory_order_relaxed);
				count.fetch_add(1, std::memory_order_relaxed);
			}
		};
		static Stage stages[5];
		static uint64_t now() {
			using namespace std::chrono;
			return duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
		}

		uint64_t decode = 0;
		std::atomic<uint64_t> published{0};
		uint64_t worker = 0;

		void decoded(uint64_t received, uint64_t time) {
			decode = time;
			stages[0].add(time - received);
		}

		void publish(uint64_t time) {
			uint64_t unset = 0;
			if (published.compare_exchange_strong(unset, time, std::memory_order_relaxed))
				stages[1].add(time - decode);
		}

		void start(uint64_t time) {
			// An already scheduled thread may claim its pending slot before
			// the listener publishes the batch. Count zero queue delay then.
			if (!published.load(std::memory_order_relaxed)) publish(time);
			auto queued = published.load(std::memory_order_relaxed);
			stages[2].add(time > queued ? time - queued : 0);
			worker = time;
		}

		uint64_t finish(uint64_t time) {
			stages[3].add(time - worker);
			return time;
		}

		static void sent(uint64_t done) {
			stages[4].add(now() - done);
		}
	};

	inline RpcProfile::Stage RpcProfile::stages[5];
}
