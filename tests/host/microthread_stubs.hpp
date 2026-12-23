// Only the surrounding services are stand-ins. The scheduler, continuation,
// suspend and return functions are compiled verbatim from src/thread.cpp.
#pragma once
#include <darlingserver/rpc-profile.hpp>
#include <atomic>
#include <cassert>
#include <ctime>
#include <cstdint>
#include <unistd.h>
#if DSERVER_ASAN
#include <sanitizer/asan_interface.h>
#endif
using dtape_thread_t = void;
inline thread_local dtape_thread_t* dtape_tls_current_thread = nullptr;
using dtape_task_t = void;
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <queue>
#include <shared_mutex>
#include <stack>
#include <stdexcept>
#include <thread>
#include <sys/types.h>
#include <ucontext.h>
#include <utility>
#include <vector>

inline void check(bool ok, const char* message) {
	if (!ok) {
		std::fprintf(stderr, "FAIL %s\n", message);
		std::_Exit(1);
	}
}

struct libsimple_lock_t {
	pthread_t owner{};
	unsigned unlocks = 0;
	std::function<void()> afterUnlock;
	std::mutex mutex;
	std::condition_variable cv;
	bool held = false;
};
#define LIBSIMPLE_LOCK_INITIALIZER {}
inline void libsimple_lock_lock(libsimple_lock_t* lock) {
	std::unique_lock guard(lock->mutex);
	lock->cv.wait(guard, [&] { return !lock->held; });
	lock->held = true;
	lock->owner = pthread_self();
}
inline void libsimple_lock_unlock(libsimple_lock_t* lock) {
	check(pthread_equal(lock->owner, pthread_self()), "suspension lock is released by its host");
	++lock->unlocks;
	{
		std::lock_guard guard(lock->mutex);
		lock->held = false;
	}
	lock->cv.notify_one();
	if (lock->afterUnlock)
		lock->afterUnlock();
}

namespace DarlingServer {
#ifdef __x86_64__
#include "fiber.inc"
#endif
struct Log {
	int endLog = 0;
	Log& debug() { return *this; }
	Log& warning() { return *this; }
	Log& error() { return *this; }
	Log& info() { return *this; }
	template<class T> Log& operator<<(const T&) { return *this; }
	static void ensureCrashStack() {}
};
struct StackPool {
	struct Stack {
		char* base = nullptr;
		size_t size = 0;
		bool isValid() const { return base != nullptr; }
	};
	void allocate(Stack& stack) { stack = {new char[131072], 131072}; }
	// Release returned stacks so ASan can detect stale references.
	void free(Stack& stack) { delete[] stack.base; stack = {}; }
};
struct Thread;
struct RpcRingLane;
struct Call {
	RpcProfile profile;
	std::function<bool()> probe;
	static bool tryProcessCallInline(Thread*, Call* call) { return call->probe && call->probe(); }
	enum class Number : uint32_t { Other, InterruptEnter, MachMsgOverwrite, SemaphoreWait, SemaphoreTimedwait,
		Sandbox, GetExecutablePath, ThreadSelfTrap, TaskSelfTrap, HostSelfTrap,
		MachReplyPort, SetThreadHandles, Uidgid, TaskIs64Bit, TidForThread,
		VchrootPath, MldrPath, Groups, MachPortDeallocate, MachPortDestruct,
		MachPortConstruct, MachPortGuard, MachPortModRefs, MachPortInsertMember, MachPortExtractMember,
		MachPortMoveMember, MachPortGetAttributes, MachPortUnguard, TaskNameForPid, PidForTask,
		SemaphoreSignal, SemaphoreSignalAll, MkTimerArm, MkTimerCancel, MkTimerDestroy,
		PsynchMutexdrop, PsynchCvsignal, PsynchCvbroad, Kprintf, ThreadGetSpecialReplyPort,
		CsopsStatus, MachPortRequestNotification, MachPortType, MachPortAllocate, MachPortInsertRight,
		MkTimerCreate, MkTimerArmLeeway, Watchports, Fileport, WorkloopSyncIpc,
		KqchanMachPortOpen, Checkin, Checkout, FilesystemIdentity };
	static bool callStatsEnabled() { return false; }
	static void recordCallExecStats(unsigned, uint64_t, bool, bool, bool, int, int) {}
	static bool canRunMachMsgInline(const Call*, void*) { return true; }
	bool isNonExecCheckout() const { return true; }
	unsigned semaphoreWaitName() const { return 1; }
	Number kind = Number::Other;
	std::function<void()> body;
	int reply = -1;
	Number number() const { return kind; }
	void processCall() { body(); }
	bool isXNUTrap() const { return true; }
	std::shared_ptr<RpcRingLane> rpcRingReply() const { return {}; }
	bool isBSDTrap() const { return false; }
	void sendBSDReply(int, unsigned) { std::abort(); }
	void sendBasicReply(int code) { reply = code; }
	void markArmingRefused() {}
};
// a stand-in process: a thread whose call throws has its process ended, and the host tests have none of their own
struct Process {
	void* _dtapeTask = this;
	pid_t id() const { return 0; }
	pid_t nsid() const { return 0; }
	bool hasPendingReplacement() const { return false; }
	static std::shared_ptr<Process> kernelProcess() { static auto kernel = std::make_shared<Process>(); return kernel; }
};
using Address = int;
struct Message {
	std::vector<char> bytes;
	Message(size_t size = 0, int = 0): bytes(size) {}
	auto& data() { return bytes; }
	void setAddress(Address) {}
	void profileReply(uint64_t) {}
};
struct SavedReplyCapture { static bool enabled() { return false; } };
struct Thread: std::enable_shared_from_this<Thread> {
	enum class DeferralState { NotDeferred, DeferredNotPending, DeferredPending };
	struct InterruptContext {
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
		std::deque<Message> savedReplies;
		std::shared_ptr<Call> interruptedCall;
		uint64_t interruptedCallSinceNs = 0;
	};
	int _tid = 1, _nstid = 1;
	std::shared_mutex _rwlock;
	StackPool::Stack _stack;
#ifdef __x86_64__
	XsimFiberContext _resumeContext{}, _syscallReturnHereDuringInterrupt{};
#else
	ucontext_t _resumeContext{}, _syscallReturnHereDuringInterrupt{};
#endif
	std::atomic<unsigned> _runningWaiters{0};
	std::shared_ptr<Process> _process = Process::kernelProcess();
	std::shared_ptr<void> _blockingWork;
	std::weak_ptr<Thread> _impersonator;
	std::shared_ptr<Thread> _impersonating;
	static void _syncDtapeCurrentCache(Thread*);
	void _recordReply(const char*, const Message* = nullptr) {}
	bool _deferReplyForS2C = false;
	Message _deferredReply;
	void _deactivateCallLocked(std::shared_ptr<Call> expectedCall);
	void pushCallReplyRaw(std::shared_ptr<Call>, const Address&, const void*, size_t);
	void _publishRingReplyLocked(std::shared_ptr<RpcRingLane>, Message&&) { std::abort(); }
	std::function<void()> _continuationCallback, _currentContinuation;
	std::function<void()> _interruptedContinuation;
	libsimple_lock_t* _unlockMeWhenSuspending = nullptr;
#if DSERVER_ASAN
	void* _asanFakeStack = nullptr;
#endif
	bool _suspended = false, _running = false, _terminating = false, _dead = false;
	bool _pendingCallOverride = false, _handlingInterruptedCall = false;
	bool _didSyscallReturnDuringInterrupt = false, _interruptedForSignal = false;
	unsigned _bsdReturnValue = 0;
	std::shared_ptr<Call> _pendingCall, _activeCall;
	uint64_t _activeCallSinceNs = 0;
	std::queue<std::shared_ptr<Call>> _pendingInterrupts;
	std::stack<InterruptContext> _interrupts;
	std::deque<Message> _pendingSavedReplies;
	std::condition_variable_any _runningCondvar;
	DeferralState _deferralState = DeferralState::NotDeferred;
	void* _dtapeThread = this;
	pthread_t host{};
	std::function<void()> onExit;
	static StackPool stackPool;
	static std::shared_ptr<Thread> currentThread();
	static void microthreadWorker();
	static void microthreadContinuation();
	static void syscallReturn(int code);
	static void _handleInterruptEnterForCurrentThread(bool transparent);
	void doWork();
	void suspend(std::function<void()> continuation = nullptr, libsimple_lock_t* unlock = nullptr);
	void setupKernelThread(std::function<void()> continuation);
	void jumpToResume(void*, size_t);
	std::shared_ptr<Process> process() const { return Process::kernelProcess(); }
	void makePendingCallActive() { _activeCall = std::move(_pendingCall); }
	void resume();
	static void runBlocking(std::function<void()> fn);
	void notifyDead() { std::abort(); }
	void _scheduleRelease() { std::abort(); }
};
struct Server {
	std::function<void(Address, const void*, size_t, uint64_t)> sendRawReply;
	// tests that resume microthreads set this; the others never schedule one
	std::function<void(std::shared_ptr<Thread>)> scheduler;
	static Server& sharedInstance() { static Server server; return server; }
	static uint64_t monotonicNs() { return 1; }
	void scheduleThread(std::shared_ptr<Thread> thread) {
		check(!!scheduler, "a thread is scheduled only where the test expects it");
		scheduler(std::move(thread));
	}
};
}

inline bool dtape_task_named_vm_unlocked(void*) { return true; }
inline int dtape_semaphore_trywait_inline(unsigned, int*) { return 0; }
inline bool dtape_thread_mach_msg_cont_can_run_inline(void*) { return true; }
inline bool dtape_thread_sema_cont_can_run_inline(void*) { return true; }
inline void dtape_thread_entering(void* context) {
	static_cast<DarlingServer::Thread*>(context)->host = pthread_self();
}
inline void dtape_thread_exiting(void* context) {
	auto* thread = static_cast<DarlingServer::Thread*>(context);
	check(pthread_equal(thread->host, pthread_self()),
		"doWork returns to the host that entered it");
	if (thread->onExit)
		thread->onExit();
}
inline void dtape_thread_sigexc_enter(void*, bool) {}
inline void dtape_thread_sigexc_enter2(void*) {}
inline DarlingServer::StackPool DarlingServer::Thread::stackPool;
inline DarlingServer::Log threadLog, microthreadLog;
