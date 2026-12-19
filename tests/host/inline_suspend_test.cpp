// Exercise the real scheduler and contended duct-tape mutex. The waiter lives
// on the call's stack and must remain linked until unlock resumes that stack.
#include "microthread_stubs.hpp"
#include <sys/queue.h>
#include MICROTHREAD_INC

using namespace DarlingServer;
static bool aborted;
static bool dtape_thread_needs_return_cleanup(void*) { return aborted; }
static void dtape_thread_returning_to_user(void* context) {
	check(aborted && !inlineCallActive, "abort cleanup has a resumable stack");
	static_cast<Thread*>(context)->suspend();
}
#include "reply.inc"

static void hostReply(bool abortPending) {
	auto thread = std::make_shared<Thread>();
	auto call = std::make_shared<Call>();
	call->kind = Call::Number::TaskIs64Bit;
	thread->_pendingCall = call;
	unsigned calls = 0, replies = 0;
	aborted = abortPending;
	call->body = [&] {
		++calls;
		check(inlineCallActive && !thread->_stack.isValid(), "host-only query starts inline");
		int result = 42;
		thread->pushCallReplyRaw(call, 7, &result, sizeof(result));
	};
	Server::sharedInstance().sendRawReply = [&](Address address, const void* data, size_t size, uint64_t) {
		int result = 42;
		check(address == 7 && size == sizeof(result) && !std::memcmp(data, &result, size),
			"deferred reply preserves its address and bytes");
		++replies;
	};
	thread->doWork();
	if (aborted) {
		check(thread->_suspended && thread->_activeCall == call && replies == 0,
			"abort cleanup parks before sending");
		thread->doWork();
	}
	check(!thread->_activeCall && calls == 1 && replies == 1, "reply once without replay");
	Server::sharedInstance().sendRawReply = nullptr;
}

struct Waiter {
	void* thread_context;
	bool queued;
	TAILQ_ENTRY(Waiter) link;
};
using dtape_mutex_link_t = Waiter;
struct dtape_mutex_t {
	uintptr_t dtape_owner = 0;
	libsimple_lock_t dtape_queue_lock;
	TAILQ_HEAD(, Waiter) dtape_queue_head;
};
struct Identity { Thread* context; };
using thread_t = Identity*;
static Identity identity;
static thread_t current_thread() { identity.context = currentThreadVar.get(); return &identity; }
#define dtape_thread_t Identity
#define dtape_thread_for_xnu_thread(t) (t)
#define dtape_log_debug(...) ((void)0)
#define panic(reason) check(false, reason)
struct Hooks {
	void thread_suspend(void* ctx, void*, void*, libsimple_lock_t* lock) {
		static_cast<Thread*>(ctx)->suspend(nullptr, lock);
	}
	void thread_resume(void* ctx) {
		check(ctx == waiting, "unlock wakes the parked executor");
		woken = true;
	}
	Thread* waiting = nullptr;
	bool woken = false;
};
static Hooks hooks, *dtape_hooks = &hooks;
#include "mutex.inc"

static void contend(Call::Number kind, bool continuation) {
	auto thread = std::make_shared<Thread>();
	auto call = std::make_shared<Call>();
	call->kind = kind;
	dtape_mutex_t mutex;
	TAILQ_INIT(&mutex.dtape_queue_head);
	mutex.dtape_owner = 1; // another microthread holds the lock
	int entries = 0, exits = 0;
	auto body = [&] {
		++entries;
		dtape_mutex_lock(&mutex);
		++exits;
		dtape_mutex_unlock(&mutex);
	};
	if (continuation) {
		thread->_activeCall = call;
		thread->setupKernelThread(body);
	} else {
		thread->_pendingCall = call;
		call->body = body;
	}
	thread->doWork();
	check(thread->_suspended && thread->_stack.isValid(), "contention parks on a retained stack");
	check(!mutex.dtape_queue_lock.held && !TAILQ_EMPTY(&mutex.dtape_queue_head), "park publishes waiter");
	hooks.waiting = thread.get();
	hooks.woken = false;
	mutex.dtape_owner = reinterpret_cast<uintptr_t>(current_thread()) | (mutex.dtape_owner & 4);
	dtape_mutex_unlock(&mutex);
	check(hooks.woken && TAILQ_EMPTY(&mutex.dtape_queue_head), "unlock dequeues waiter");
	thread->doWork();
	check(!thread->_suspended && !thread->_stack.isValid() && entries == 1 && exits == 1,
		"wake finishes the original frame once");
}

int main() {
	using N = Call::Number;
	auto runner = std::make_shared<Thread>();
	auto client = std::make_shared<Thread>();
	runner->_suspended = true;
	client->_impersonator = runner;
	unsigned wakes = 0;
	Server::sharedInstance().scheduler = [&](std::shared_ptr<Thread> target) {
		check(target == runner, "wake reaches the impersonating executor");
		++wakes;
	};
	client->resume();
	check(wakes == 1, "a deferred client's mutex wake reaches the runner once");
	for (auto kind : {N::MachPortDeallocate, N::MachMsgOverwrite, N::WorkloopSyncIpc, N::SemaphoreWait,
			N::SemaphoreTimedwait, N::SetThreadHandles, N::Sandbox, N::KqchanMachPortOpen,
			N::Checkin, N::Checkout, N::Uidgid, N::PsynchMutexdrop, static_cast<N>(0x58530013U)})
		contend(kind, false);
	for (auto kind : {N::MachMsgOverwrite, N::SemaphoreWait, N::SemaphoreTimedwait})
		contend(kind, true);
	hostReply(false);
	hostReply(true);
	std::puts("PASS inline reply and stackful abort cleanup send once");
	std::puts("PASS contended calls and resumed continuations retain their mutex waiter");
}
