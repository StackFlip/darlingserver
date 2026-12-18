// No MIG ID, descriptor shape or queue snapshot can waive a resumable
// stack. Exercise both the initial wait and a stack-preserving re-park
// before the XNU wake, using the scheduler compiled from thread.cpp.
#include "microthread_stubs.hpp"
#include MICROTHREAD_INC

using namespace DarlingServer;

int main() {
	using N = Call::Number;
	check(!isInlineSafeCall(N::MachMsgOverwrite), "all Mach messages need a stack");
	for (auto kind : {N::MachMsgOverwrite, N::SemaphoreWait, N::SemaphoreTimedwait}) {
		auto thread = std::make_shared<Thread>();
		auto call = std::make_shared<Call>();
		call->kind = kind;
		thread->_pendingCall = call;
		libsimple_lock_t gate;
		int calls = 0, continuations = 0;
		bool waiting = true;
		call->body = [&] {
			++calls;
			libsimple_lock_lock(&gate);
			thread->suspend([&] {
				++continuations;
				while (waiting) {
					libsimple_lock_lock(&gate);
					thread->suspend(nullptr, &gate);
				}
				Thread::syscallReturn(42);
			}, &gate);
			check(false, "original frame was discarded");
		};
		thread->doWork();
		check(thread->_suspended && !thread->_stack.isValid() && gate.unlocks == 1,
			"initial wait hands off its continuation");
		thread->_pendingCall = std::make_shared<Call>();
		thread->_pendingCall->body = [] { check(false, "queued RPC must not displace the wait"); };
		thread->doWork();
		check(thread->_suspended && thread->_stack.isValid() && gate.unlocks == 2 && call->reply == -1,
			"unrelated dispatch re-parks the continuation with its stack");
		waiting = false;
		thread->doWork();
		check(!thread->_suspended && !thread->_stack.isValid() && call->reply == 42 &&
			calls == 1 && continuations == 1, "real wake completes the original RPC once");
	}
	std::puts("PASS Mach and semaphore waits re-park until a real wake");
}
