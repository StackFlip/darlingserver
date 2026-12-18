// Submission never executes callbacks on the caller, including during spin.
#include <darlingserver/workers.hpp>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <vector>

// Item 16 is beyond the first worker's local batch. A sleeping peer must
// pick it up even when the worker that ran the warmup is still spinning.
static void dependentBatch(bool warmup, bool allowSpin = true) {
	using namespace std::chrono_literals;
	std::mutex mutex;
	std::condition_variable progress;
	bool warmed = false, released = false;
	unsigned completed = 0;
	DarlingServer::WorkQueue<unsigned> workers([&](unsigned item) {
		std::unique_lock lock(mutex);
		if (item == 17) {
			warmed = true;
		} else {
			if (item == 0) assert(progress.wait_for(lock, 2s, [&] { return released; }));
			if (item == 16) released = true;
			++completed;
		}
		progress.notify_all();
	}, allowSpin);
	std::vector<unsigned> items;
	for (unsigned i = 0; i <= 16; ++i) items.push_back(i);
	std::this_thread::sleep_for(10ms);
	std::unique_lock lock(mutex);
	if (warmup) {
		workers.push(17);
		assert(progress.wait_for(lock, 2s, [&] { return warmed; }));
	}
	workers.pushMany(items);
	assert(progress.wait_for(lock, 3s, [&] { return completed == 17; }));
}

static void checkSubmission(bool allowSpin) {
	using namespace DarlingServer;
	if (!Config::singleThreadedWorkQueue) {
		dependentBatch(false);
		dependentBatch(true);
		dependentBatch(true, false);
	}
	const auto submitter = std::this_thread::get_id();
	std::mutex mutex;
	std::condition_variable done;
	unsigned completed = 0;
	std::vector<bool> seen(4096);
	WorkQueue<unsigned>* queue;
	WorkQueue<unsigned> workers([&](unsigned item) {
		assert(std::this_thread::get_id() != submitter);
		if (item == 0) queue->push(1);
		std::lock_guard lock(mutex);
		assert(item < seen.size() && !seen[item]);
		seen[item] = true;
		++completed;
		done.notify_one();
	}, allowSpin);
	queue = &workers;
	for (unsigned i = 0; i < seen.size(); i += 32) {
		if (i == 2048) std::this_thread::sleep_for(std::chrono::milliseconds(10));
		std::vector<unsigned> batch;
		for (unsigned j = i; j < i + 32; ++j)
			if (j != 1) batch.push_back(j);
		workers.pushMany(batch);
		assert(batch.empty());
		std::unique_lock lock(mutex);
		assert(done.wait_for(lock, std::chrono::seconds(2), [&] { return completed == i + 32; }));
	}
}

int main() {
	checkSubmission(false);
	checkSubmission(true);
}
