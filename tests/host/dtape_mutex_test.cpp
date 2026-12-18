#include <cassert>
#include <condition_variable>
#include <cstdio>
#include <cstdint>
#include <mutex>
#include <sys/queue.h>
#include <thread>
#include <unistd.h>
#include <vector>

using libsimple_lock_t = std::mutex;
static void libsimple_lock_lock(std::mutex* lock) { lock->lock(); }
static bool libsimple_lock_try_lock(std::mutex* lock) { return lock->try_lock(); }
static void libsimple_lock_unlock(std::mutex* lock) { lock->unlock(); }
struct dtape_mutex_link_t {
	TAILQ_ENTRY(dtape_mutex_link_t) link;
	void* thread_context;
	bool queued;
};
struct dtape_mutex_t {
	volatile uintptr_t dtape_owner = 0;
	std::mutex dtape_queue_lock;
	TAILQ_HEAD(, dtape_mutex_link_t) dtape_queue_head;
};
struct dtape_thread_t {
	void* context = this;
	std::mutex wake_mu;
	std::condition_variable wake;
	bool ready = false;
};
using thread_t = dtape_thread_t*;
static thread_local thread_t identity;
static thread_t current_thread() { return identity; }
#define dtape_thread_for_xnu_thread(t) (t)
#define panic(reason) assert(false && reason)
struct Hooks {
	void thread_suspend(void* ctx, void*, void*, std::mutex* queue) {
		auto* self = static_cast<thread_t>(ctx);
		std::unique_lock wait_lock(self->wake_mu);
		queue->unlock();
		self->wake.wait(wait_lock, [&] { return self->ready; });
		self->ready = false;
	}
	void thread_resume(void* ctx) {
		auto* waiter = static_cast<thread_t>(ctx);
		{
			std::lock_guard lock(waiter->wake_mu);
			waiter->ready = true;
		}
		waiter->wake.notify_one();
	}
};
static Hooks hooks, *dtape_hooks = &hooks;
#include "mutex.inc"

int main() {
	alarm(30);
	dtape_mutex_t mutex;
	TAILQ_INIT(&mutex.dtape_queue_head);
	dtape_thread_t owner;
	assert(dtape_mutex_try_lock(&mutex) && mutex.dtape_owner == 2);
	identity = &owner;
	assert(!dtape_mutex_try_lock(&mutex));
	identity = nullptr;
	dtape_mutex_unlock(&mutex);
	identity = &owner;
	mutex.dtape_owner = reinterpret_cast<uintptr_t>(identity);
	dtape_mutex_unlock(&mutex);
	unsigned count = 0;
	std::vector<std::thread> workers;
	for (int i = 0; i < 8; ++i) {
		workers.emplace_back([&, i] {
			dtape_thread_t thread;
			identity = i ? &thread : nullptr;
			for (int j = 0; j < 20000; ++j) {
				if (!(j & 1) || !dtape_mutex_try_lock(&mutex)) dtape_mutex_lock(&mutex);
				unsigned before = count;
				if (!(j % 257)) std::this_thread::yield();
				count = before + 1;
				dtape_mutex_unlock(&mutex);
			}
		});
	}
	for (auto& worker : workers) worker.join();
	assert(count == 160000 && !mutex.dtape_owner && TAILQ_EMPTY(&mutex.dtape_queue_head));
	std::puts("PASS mixed mutex owners, direct unlock and 160000 contended critical sections");
}
