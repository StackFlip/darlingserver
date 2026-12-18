// Exercise scheduler admission with the real semaphore fast-path decision.
#include "microthread_stubs.hpp"
#include MICROTHREAD_INC
#include <climits>
using namespace DarlingServer;
struct Semaphore {
	bool active = true;
	int count = 1;
	std::mutex waitq;
};
using semaphore_t = Semaphore*;
#define waitq_lock_try(q) ((q)->try_lock())
#define semaphore_unlock(s) ((s)->waitq.unlock())
#include "semaphore.inc"

int main() {
	Semaphore sem;
	for (bool contended : {false, true}) {
		auto thread = std::make_shared<Thread>();
		auto call = std::make_shared<Call>();
		thread->_pendingCall = call;
		call->kind = Call::Number::SemaphoreWait;
		sem.count = 1;
		std::atomic<bool> held{false}, release{false};
		std::thread owner([&] {
			if (!contended) return;
			std::lock_guard guard(sem.waitq);
			held = true;
			while (!release) std::this_thread::yield();
		});
		while (contended && !held) std::this_thread::yield();
		unsigned probes = 0, entries = 0;
		call->probe = [&] {
			++probes;
			check(inlineCallActive && !thread->_stack.isValid(), "probe before allocation");
			return dtape_semaphore_try_adjust(&sem, false);
		};
		call->body = [&] {
			++entries;
			check(!inlineCallActive && thread->_stack.isValid(), "miss runs stackfully");
			thread->suspend();
			--sem.count;
		};
		thread->doWork();
		check(probes == 1 && entries == unsigned(contended), "exactly one attempt");
		if (contended) check(thread->_suspended && thread->_stack.isValid() && sem.count == 1, "park without commit");
		release = true;
		owner.join();
		if (contended) thread->doWork();
		check(!thread->_stack.isValid() && sem.count == 0 && probes == 1, "resume without replay");
		check(!dtape_semaphore_try_adjust(&sem, false), "zero count waits stackfully");
		check(dtape_semaphore_try_adjust(&sem, true) && sem.count == 1, "signal without waiter");
		sem.count = -1;
		check(!dtape_semaphore_try_adjust(&sem, true) && sem.count == -1, "waiter requires wake");
	}
	std::puts("PASS try-only inline semaphore and contended retained-stack fallback");
}
