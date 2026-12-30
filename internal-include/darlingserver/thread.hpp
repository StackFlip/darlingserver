/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef _DARLINGSERVER_THREAD_HPP_
#define _DARLINGSERVER_THREAD_HPP_

#include <memory>
#include <darlingserver/saved_reply_ring.hpp>
#include <sys/types.h>
#include <mutex>
#include <atomic>
#include <condition_variable>
#include <stack>
#include <queue>
#include <atomic>
#include <deque>
#include <optional>
#include <ostream>
#include <vector>

#include <darlingserver/message.hpp>
#include <darlingserver/duct-tape.h>
#include <darlingserver/logging.hpp>
#include <darlingserver/stack-pool.hpp>
#include <darlingserver/registry.hpp>

#ifdef __x86_64__
#include <cstring>
#else
#include <ucontext.h>
#endif

struct DTapeHooks;

namespace DarlingServer {
#ifdef __x86_64__
	struct XsimFiberContext {
		uint64_t rbx;
		uint64_t rbp;
		uint64_t r12;
		uint64_t r13;
		uint64_t r14;
		uint64_t r15;
		uint64_t rsp;
		uint64_t rip;
		uint32_t mxcsr;
		uint16_t fcw;
		uint16_t pad;
	};
	static_assert(sizeof(XsimFiberContext) == 72, "XsimFiberContext layout");
	extern "C" int xsim_fiber_save(XsimFiberContext* ctx) __attribute__((returns_twice, noinline));
	extern "C" [[noreturn]] void xsim_fiber_jump(const XsimFiberContext* ctx) __attribute__((noinline));
#endif

	class Process;
	class Call;
	struct InlineMachMsgState;

	class RpcRingLane;

	class Thread: public std::enable_shared_from_this<Thread>, public Loggable {
		friend class Process;
		friend class Call; // HACK, see call.cpp
		friend class Registry<Thread>;

	public:
		enum class RunState {
			Dead = dtape_thread_state_dead,
			Running = dtape_thread_state_running,
			Stopped = dtape_thread_state_stopped,
			Interruptible = dtape_thread_state_interruptible,
			Uninterruptible = dtape_thread_state_uninterruptible,
		};

	private:
		enum class DeferralState: uint8_t {
			/**
			 * The thread has not been told to defer execution.
			 */
			NotDeferred,
			/**
			 * The thread has been told to defer execution, but no executions have actually been deferred yet.
			 */
			DeferredNotPending,
			/**
			 * The thread has been told to defer execution and there are one or more executions that have actually been deferred.
			 */
			DeferredPending,
		};

		SavedReplyCapture::Ring _replyEvents;
        void _recordReply(const char* kind, const Message* message = nullptr, bool force = false);
        void _dumpReplyCollision(const Message& incoming);
		pid_t _tid;
		pid_t _nstid;
		EternalID _eid;
		std::shared_ptr<Process> _process;
		std::shared_ptr<Call> _pendingCall;
		Address _address;
		mutable std::mutex _rwlock;
		// Held by the spawning thread until its child or exec checkout takes the prepared actions.
		struct PendingSpawnPorts {
			uint64_t ticket;
			dtape_spawn_port_actions_t* actions;
			pid_t originPID;
			FD origin;
		};
		std::optional<PendingSpawnPorts> _spawnPorts;
		dtape_spawn_port_actions_t* _takeSpawnPortsLocked();
		StackPool::Stack _stack;
#if DSERVER_ASAN
		void* _asanFakeStack = nullptr;
#endif
		bool _suspended = false;
#ifdef __x86_64__
		XsimFiberContext _resumeContext;
#else
		ucontext_t _resumeContext;
#endif
		dtape_thread_t* _dtapeThread;
		// Worker-local recipient of remote memory operations during channel copyout.
		std::shared_ptr<Thread> _channelMemoryTarget;
		dtape_thread_t* retainDuctTapeThread();
		std::function<void()> _continuationCallback = nullptr;
		std::function<void()> _currentContinuation;
		bool _running = false;
		bool _terminating = false;
		std::shared_ptr<Call> _activeCall = nullptr;
		std::shared_ptr<void> _blockingWork;
		std::weak_ptr<Thread> _impersonator;
		// CLOCK_MONOTONIC time at which `_activeCall` became active, for the state dump; guarded by `_rwlock`
		uint64_t _activeCallSinceNs = 0;
		std::shared_ptr<RpcRingLane> _rpcRingLane;
		void _publishRingReplyLocked(const std::shared_ptr<RpcRingLane>& lane, Message&& reply);
		std::shared_ptr<Thread> _impersonating = nullptr;
		bool _processingSignal = false;
		bool _pendingCallOverride = false;
		struct S2CChannel;
		// Leaf lock for the two members below.
		mutable std::mutex _s2cMutex;
		std::shared_ptr<S2CChannel> _s2cChannel;
		bool _s2cRetired = false;
		std::condition_variable_any _runningCondvar;
		std::atomic<uint32_t> _runningWaiters{0};
		static inline void _syncDtapeCurrentCache(Thread* th);
		DeferralState _deferralState = DeferralState::NotDeferred;
		uint32_t _bsdReturnValue = 0;
		bool _interruptedForSignal = false;
		std::function<void()> _interruptedContinuation = nullptr;
#ifdef __x86_64__
		XsimFiberContext _syscallReturnHereDuringInterrupt;
#else
		ucontext_t _syscallReturnHereDuringInterrupt;
#endif
		bool _didSyscallReturnDuringInterrupt = false;
		bool _handlingInterruptedCall = false;
		bool _deferReplyForS2C = false;
		std::optional<Message> _deferredReply = std::nullopt;

		struct InterruptContext {
			// Replies to send once the interrupt is over, in the order they were sent originally.
			std::deque<Message> savedReplies;
			std::shared_ptr<Call> interruptedCall = nullptr;
			StackPool::Stack savedStack;
#ifdef __x86_64__
			XsimFiberContext savedResume{};
#else
			ucontext_t savedResume{};
#endif
#if DSERVER_ASAN
			void* savedFakeStack = nullptr;
			void* interruptFakeStack = nullptr;
#endif
			std::function<void()> continuation;
			int signal = 0;
			// `_activeCallSinceNs` of the call that was interrupted; the handler's own calls overwrite the thread's stamp
			uint64_t interruptedCallSinceNs = 0;
		};
		std::stack<InterruptContext> _interrupts;
		std::queue<std::shared_ptr<Call>> _pendingInterrupts;
		// Replies the client pushed back for an interrupt_enter we haven't started handling yet (pending or in _pendingInterrupts).
		std::deque<Message> _pendingSavedReplies;
		bool _dead = false;
		std::shared_ptr<Thread> _selfReference = nullptr;
		// Duct-taped threads whose context is this object. Exec adds one while others can still hold the previous one.
		std::atomic<uint32_t> _dtapeThreadCount{1};

		static void microthreadWorker();
		static void microthreadContinuation();

		friend struct ::DTapeHooks;

		std::shared_ptr<S2CChannel> _ensureS2CChannel();
		// Fails every S2C call that is under way on this thread. A retired thread accepts no new ones.
		void _cancelS2C(bool retire);
		std::optional<Message> _s2cPerform(Message&& call, dserver_s2c_msgnum_t expectedReplyNumber, size_t expectedReplySize, int& outErrno);
		// The client answered an S2C call.
		void _s2cReceiveReply(Message&& reply);
		// The client is in the handler of the signal that asks for an S2C call. Returns 0 or a negated Linux errno.
		int _s2cServeInterrupt();

		uintptr_t _mmap(uintptr_t address, size_t length, int protection, int flags, int fd, off_t offset, int& outErrno);
		int _munmap(uintptr_t address, size_t length, int& outErrno);
		int _mprotect(uintptr_t address, size_t length, int protection, int& outErrno);
		int _msync(uintptr_t address, size_t size, int sync_flags, int& outErrno);

		void _deferLocked(bool wait, std::unique_lock<std::mutex>& lock);
		void _undeferLocked(std::unique_lock<std::mutex>& lock);

		void _deactivateCallLocked(std::shared_ptr<Call> expectedCall);

		[[noreturn]]
		void jumpToResume(void* stack, size_t stackSize);

		void _dispose();
		void _scheduleRelease();

		static void _handleInterruptEnterForCurrentThread(bool transparent);

		static StackPool stackPool;

		void _setEternalID(EternalID eid);

	public:
		using ID = pid_t;
		using NSID = ID;

		struct KernelThreadConstructorTag {};

		Thread(std::shared_ptr<Process> process, NSID nsid, void* stackHint = nullptr);
		Thread(KernelThreadConstructorTag tag);
		~Thread() noexcept(false);

		void registerWithProcess();

		Thread(const Thread&) = delete;
		Thread& operator=(const Thread&) = delete;
		Thread(Thread&&) = delete;
		Thread& operator=(Thread&&) = delete;

		std::shared_ptr<Process> process() const;
		bool fillMachPortChannel(dtape_kqchan_mach_port_t* channel,
		    dserver_kqchan_reply_mach_port_read_t* reply, uint64_t buffer, uint64_t bufferSize, bool stackData, bool* hasMoreEvents);

		std::shared_ptr<Call> pendingCall() const;
		void setPendingCall(std::shared_ptr<Call> newPendingCall);
		bool trySetInlineCall(std::shared_ptr<Call> newPendingCall);
		bool attachRpcRingLane(const std::shared_ptr<RpcRingLane>& lane);
		bool armRingCall(const std::shared_ptr<Call>& call, const std::shared_ptr<RpcRingLane>& lane);
		void dropRpcRingLane(const RpcRingLane* expected = nullptr);

		std::shared_ptr<Call> activeCall() const;
		void deactivateCall(std::shared_ptr<Call> expectedCall);
		std::shared_ptr<Call> deactivateCallRaw(const Call* expectedCall);

		bool waitingForReply() const;

		/**
		 * The TID of this Thread as seen from darlingserver's namespace.
		 */
		ID id() const;

		/**
		 * The TID of this Thread as seen from within the container (i.e. launchd's namespace).
		 */
		NSID nsid() const;

		EternalID eternalID() const;

		Address address() const;
		void setAddress(Address address);

		void doWork();
		static void runInline(const std::function<void()>& work);

		/**
		 * NOTE: This currently only works if this thread is the current thread.
		 *       It will throw an error in all other cases.
		 */
		void suspend(std::function<void()> continuationCallback = nullptr, libsimple_lock_t* unlockMe = nullptr);
		void resume();
		void terminate();

		void setThreadHandles(uintptr_t pthreadHandle, uintptr_t dispatchQueueAddress);

		void startKernelThread(std::function<void()> startupCallback);
		void setupKernelThread(std::function<void()> startupCallback);

		/**
		 * Pretend to be another thread for the purpose of running duct-taped code.
		 *
		 * This is useful, for example, to trick duct-taped code into thinking
		 * that it's running on a particular user microthread when in fact
		 * it is running on a kernel microthread.
		 *
		 * Pass `nullptr` to reset.
		 */
		void impersonate(std::shared_ptr<Thread> thread);

		/**
		 * The thread that this thread is impersonating.
		 */
		std::shared_ptr<Thread> impersonatingThread() const;

		void loadStateFromUser(uint64_t threadState, uint64_t floatState);
		void saveStateToUser(uint64_t threadState, uint64_t floatState);

		int pendingSignal() const;

		/**
		 * Sets the new pending signal for this thread and returns the previous one.
		 */
		int setPendingSignal(int signal);

		void processSignal(int bsdSignalNumber, int linuxSignalNumber, int senderPid, int code, uintptr_t signalAddress, uintptr_t threadStateAddress, uintptr_t floatStateAddress);

		void handleSignal(int signal);

		void setPendingCallOverride(bool pendingCallOverride);

		uintptr_t allocatePages(size_t pageCount, int protection, uintptr_t addressHint, bool fixed, bool overwrite);
		void freePages(uintptr_t address, size_t pageCount);
		uintptr_t mapFile(int fd, size_t pageCount, int protection, uintptr_t addressHint, size_t pageOffset, bool fixed, bool overwrite, bool copyOnWrite = false);
		void changeProtection(uintptr_t address, size_t pageCount, int protection);
		void syncMemory(uintptr_t address, size_t size, int sync_flags);

		void defer(bool wait = false);
		void undefer();
		void waitUntilNotRunning();
		void waitUntilRunning();

		/**
		 * @note Only to be used for BSD syscalls and only for the current thread!
		 */
		uint32_t* bsdReturnValuePointer();

		void pushCallReply(std::shared_ptr<Call> expectedCall, Message&& reply);
		void pushCallReplyRaw(std::shared_ptr<Call> expectedCall, const Address& address, const void* data, size_t size);
		InlineMachMsgState* activeInlineMachState() const noexcept;

		RunState getRunState() const;

		bool waitWhileUserSuspended(uintptr_t threadStateAddress, uintptr_t floatStateAddress);
		void sendSignal(int signal) const;

		/**
		 * Informs this Thread instance that the thread it was managing has died.
		 */
		void notifyDead();
		bool isDead() const;

		/**
		 * Writes what this thread has outstanding, for the runtime state dump. Never blocks: if `_rwlock` is held it
		 * writes only the identity fields.
		 *
		 * The interrupt fields describe the INNERMOST entry only, since `_interrupts` is a stack and cannot be
		 * iterated. With `interrupts` greater than 1 there are parked calls and saved replies in the outer entries
		 * that are not shown, so `topSavedReplies` plus `pendingSavedReplies` is a lower bound on the replies the
		 * server is holding, never a total.
		 */
		void describeState(std::ostream& out) const;

		/**
		 * @note Only to be used by direct XNU traps! (e.g. Mach IPC, psynch, etc.)
		 */
		static void syscallReturn(int resultCode);

		static std::shared_ptr<Thread> currentThread();
		static dtape_thread_t* currentDtapeThread();
		static dtape_task_t* currentDtapeTask();
		static void refreshCurrentDtapeCache();

		/**
		 * Returns the Thread that corresponds to the given thread port in the current port space.
		 *
		 * @note This function may only be called from a microthread context.
		 */
		static std::shared_ptr<Thread> threadForPort(uint32_t thread_port);

		/**
		 * Schedules the given function to be called within a duct-taped kernel microthread.
		 */
		static void kernelAsync(std::function<void()> fn);
		// Offload native blocking work only. The callback has no XNU context.
		static void runBlocking(std::function<void()> fn);

		/**
		 * Runs the given function on a duct-taped kernel microthread and waits for it to return.
		 */
		static void kernelSync(std::function<void()> fn);

		static void interruptDisable();
		static void interruptEnable();

		void logToStream(Log::Stream& stream) const;
	};
};

#endif // _DARLINGSERVER_THREAD_HPP_
