#include <process_signal.hpp>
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

#include "darlingserver/registry.hpp"
#include <darlingserver/rpc-ring-lane.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/process.hpp>
#include <darlingserver/kqchan.hpp>
#include <darlingserver/call.hpp>
#include <darlingserver/server.hpp>
#include <darlingserver/logging.hpp>
#include <filesystem>
#include <fstream>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

#include <sys/mman.h>
#include <signal.h>

#include <darlingserver/duct-tape.h>
#include <atomic>

#include <sys/syscall.h>

#if DSERVER_ASAN
	#include <sanitizer/asan_interface.h>
#endif

#include <rtsig.h>

#include <assert.h>

#include <limits>
#include <mutex>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <vector>
#if defined(__aarch64__)
#include <sys/uio.h>
#include <elf.h>
#endif

// 64KiB should be enough for us
#define THREAD_STACK_SIZE (64 * 1024ULL)
#define USE_THREAD_GUARD_PAGES 1
#define IDLE_THREAD_STACK_COUNT 1024

static thread_local std::shared_ptr<DarlingServer::Thread> currentThreadVar = nullptr;
static thread_local dtape_task_t* xsimCachedDtapeTask = nullptr;
static thread_local bool returningToThreadTop = false;
static thread_local bool inlineCallActive = false;

static thread_local bool tlsWorkStatsActive = false;
static thread_local uint64_t tlsWorkStartNs = 0;
static thread_local uint32_t tlsWorkCallNum = 0;
static thread_local bool tlsWorkIsInline = false;
static thread_local bool tlsWorkIsKernel = false;
static thread_local bool tlsWorkIsResume = false;
static thread_local int32_t tlsWorkLinuxPid = 0;
static thread_local int32_t tlsWorkDarwinPid = 0;

static inline uint64_t xsimMonoNs() {
	struct timespec ts{};
	::clock_gettime(CLOCK_MONOTONIC, &ts);
	return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

static inline bool isInlineSafeCall(DarlingServer::Call::Number n) {
	using Number = DarlingServer::Call::Number;
	const uint32_t raw = static_cast<uint32_t>(n);
	// Even spin locks and waitq locks can park a duct-tape microthread.
	// Never probe a Mach queue here: the probe itself takes those locks
	// while we still hold _rwlock, before a resume context exists. Neither
	// MIG IDs nor a zero timeout guarantee a stackless send or copyout.
	// These two copy-arena operations use only the native arena interlock.
	if (raw == 0x58530011U || raw == 0x58530012U) {
		return true;
	}
	switch (n) {
		case Number::GetExecutablePath:
		case Number::TaskIs64Bit:
		case Number::VchrootPath:
		case Number::MldrPath:
		case Number::Kprintf:
		case Number::FilesystemIdentity:
			return true;
		default:
			return false;
	}
};
#ifdef __x86_64__
static thread_local DarlingServer::XsimFiberContext backToThreadTopContext;

extern "C" {
__asm__(
".text\n"
".p2align 4\n"
".globl xsim_fiber_save\n"
".type xsim_fiber_save, @function\n"
"xsim_fiber_save:\n"
"  movq %rbx, 0(%rdi)\n"
"  movq %rbp, 8(%rdi)\n"
"  movq %r12, 16(%rdi)\n"
"  movq %r13, 24(%rdi)\n"
"  movq %r14, 32(%rdi)\n"
"  movq %r15, 40(%rdi)\n"
"  leaq 8(%rsp), %rax\n"
"  movq %rax, 48(%rdi)\n"
"  movq (%rsp), %rax\n"
"  movq %rax, 56(%rdi)\n"
"  stmxcsr 64(%rdi)\n"
"  fnstcw 68(%rdi)\n"
"  xorl %eax, %eax\n"
"  ret\n"
".size xsim_fiber_save, .-xsim_fiber_save\n"
"\n"
".p2align 4\n"
".globl xsim_fiber_jump\n"
".type xsim_fiber_jump, @function\n"
"xsim_fiber_jump:\n"
"  movq 0(%rdi), %rbx\n"
"  movq 8(%rdi), %rbp\n"
"  movq 16(%rdi), %r12\n"
"  movq 24(%rdi), %r13\n"
"  movq 32(%rdi), %r14\n"
"  movq 40(%rdi), %r15\n"
"  ldmxcsr 64(%rdi)\n"
"  fldcw 68(%rdi)\n"
"  movq 48(%rdi), %rsp\n"
"  movq 56(%rdi), %rcx\n"
"  movl $1, %eax\n"
"  jmp *%rcx\n"
".size xsim_fiber_jump, .-xsim_fiber_jump\n"
);
}

static inline void xsim_fiber_make(
	DarlingServer::XsimFiberContext* ctx,
	void* stackBase,
	size_t stackSize,
	void (*entry)()
) {
	memset(ctx, 0, sizeof(*ctx));
	uintptr_t top = (reinterpret_cast<uintptr_t>(stackBase) + stackSize) & ~uintptr_t(15);
	top -= sizeof(uint64_t);
	*reinterpret_cast<uint64_t*>(top) = 0;
	ctx->rsp = static_cast<uint64_t>(top);
	ctx->rip = reinterpret_cast<uint64_t>(entry);
	ctx->mxcsr = 0x1F80u;
	ctx->fcw = 0x037Fu;
}

__attribute__((noinline))
static std::shared_ptr<DarlingServer::Thread>& xsimCurrentThreadVar() {
	asm volatile("" ::: "memory");
	return currentThreadVar;
}

__attribute__((noinline))
static DarlingServer::XsimFiberContext* xsimBackToThreadTopContext() {
	asm volatile("" ::: "memory");
	return &backToThreadTopContext;
}
#else
static thread_local ucontext_t backToThreadTopContext;
#endif
static thread_local libsimple_lock_t* unlockMeWhenSuspending = nullptr;

/**
 * Our microthreads use cooperative multitasking, so we don't really use interrupts per-se.
 * Rather, this is an indication to our cooperative scheduler that the microthread is doing something and
 * expects to continue to have control of the executing thread. If it calls a function/method that
 * would cause it to relinquish control of the thread, this should be considered an error.
 *
 * This is primarily of use for debugging duct-tape code and ensuring certain assumptions made in the duct-tape code hold true.
 */
static thread_local uint64_t interruptDisableCount = 0;

#if DSERVER_ASAN
	static thread_local void* asanOldFakeStack = nullptr;
	static thread_local const void* asanOldStackBottom = nullptr;
	static thread_local size_t asanOldStackSize = 0;
#endif

static DarlingServer::Log threadLog("thread");

inline void DarlingServer::Thread::_syncDtapeCurrentCache(Thread* th) {
	if (!th) {
		dtape_tls_current_thread = nullptr;
		xsimCachedDtapeTask = nullptr;
		return;
	}
	Thread* effective = th->_impersonating ? th->_impersonating.get() : th;
	dtape_tls_current_thread = effective->_dtapeThread;
	xsimCachedDtapeTask = effective->_process ? effective->_process->_dtapeTask : nullptr;
};

namespace {
	struct RunningWaiterGuard {
		std::atomic<uint32_t>& counter;
		explicit RunningWaiterGuard(std::atomic<uint32_t>& c): counter(c) {
			counter.fetch_add(1, std::memory_order_seq_cst);
		}
		~RunningWaiterGuard() {
			counter.fetch_sub(1, std::memory_order_seq_cst);
		}
	};
};

DarlingServer::StackPool DarlingServer::Thread::stackPool(IDLE_THREAD_STACK_COUNT, THREAD_STACK_SIZE, USE_THREAD_GUARD_PAGES);

DarlingServer::Thread::Thread(std::shared_ptr<Process> process, NSID nsid, void* stackHint):
	_nstid(nsid),
	_process(process)
{
	_tid = -1;

	auto& tidRegistry = threadRegistry();
	if (_nstid > 0 && !tidRegistry.lookupEntryByID(_nstid).has_value()) {
		std::ifstream directStatus("/proc/" + std::to_string(process->id()) + "/task/" + std::to_string(_nstid) + "/status");
		if (directStatus.is_open()) {
			std::string line;
			while (std::getline(directStatus, line)) {
				if (line.size() >= sizeof("NSpid") - 1 && line.compare(0, sizeof("NSpid") - 1, "NSpid") == 0) {
					auto pos = line.find_last_of('\t');
					const char* idStr = (pos != line.npos) ? (line.c_str() + pos + 1) : "";
					char* idEnd = nullptr;
					long parsedNstid = std::strtol(idStr, &idEnd, 10);
					if (idEnd != idStr && parsedNstid == _nstid) {
						_tid = _nstid;
					}
					break;
				}
			}
		}
	}

	if (_tid == -1)
	for (const auto& entry: std::filesystem::directory_iterator("/proc/" + std::to_string(process->id()) + "/task")) {
		const std::string filename = entry.path().filename().native();
		char* nameEnd = nullptr;
		long candidateTid = std::strtol(filename.c_str(), &nameEnd, 10);
		if (nameEnd != filename.c_str() && *nameEnd == '\0' && candidateTid > 0) {
			if (tidRegistry.lookupEntryByID(static_cast<ID>(candidateTid)).has_value()) {
				continue;
			}
		}

		std::ifstream statusFile(entry.path() / "status");
		std::string line;

		while (std::getline(statusFile, line)) {
			if (line.size() >= sizeof("NSpid") - 1 && line.compare(0, sizeof("NSpid") - 1, "NSpid") == 0) {
				auto pos = line.find_last_of('\t');
				const char* idStr = (pos != line.npos) ? (line.c_str() + pos + 1) : "";

				if (*idStr == '\0') {
					throw std::runtime_error("Failed to parse thread ID");
				}

				char* idEnd = nullptr;
				long parsedNstid = std::strtol(idStr, &idEnd, 10);
				if (idEnd == idStr) {
					throw std::runtime_error("Failed to parse thread ID");
				}

				if (parsedNstid != _nstid) {
					break;
				}

				_tid = (nameEnd != filename.c_str() && *nameEnd == '\0' && candidateTid > 0)
					? static_cast<ID>(candidateTid)
					: std::stoi(filename);

				break;
			}
		}

		if (_tid != -1) {
			break;
		}
	}

	// if we can't determine the thread id from procfs, try some other more costly methods.
	if (_tid == -1) {
		std::vector<pid_t> ids;
		auto& registry = threadRegistry();
		for (const auto& entry: std::filesystem::directory_iterator("/proc/" + std::to_string(process->id()) + "/task")) {
			pid_t currentId = std::stoi(entry.path().filename().string());
			// Skip threads that are already registered, as we're sure they're not the ones we want.
			if (registry.lookupEntryByID(currentId).has_value()) {
				continue;
			}
			ids.push_back(currentId);
		}

		// we're sure this is the thread we want as this is the only unregistered thread.
		if (ids.size() == 1) {
			_tid = ids[0];
		} else if (stackHint != nullptr) {
			pid_t chosenId = -1;
			intptr_t nearest = std::numeric_limits<intptr_t>::max();

			for (auto id : ids) {
				if (ptrace(PTRACE_ATTACH, id, 0, 0) == -1) {
					continue;
				}

				int status;
				int waitStatus = waitpid(id, &status, 0);

				if (waitStatus < 0) {
					continue;
				}

#if defined(__aarch64__)
				struct user_regs_struct regs;
				struct iovec iov = { &regs, sizeof(regs) };
				if (ptrace(PTRACE_GETREGSET, id, (void*)NT_PRSTATUS, &iov) == -1) {
					continue;
				}
				intptr_t stackDiff = (intptr_t)stackHint - (intptr_t)regs.sp;
				if (stackDiff >= 0 && stackDiff < nearest) {
#elif defined(__x86_64__)
				struct user_regs_struct regs;
				if (ptrace(PTRACE_GETREGS, id, 0, &regs) == -1) {
					continue;
				}
				intptr_t stackDiff = (intptr_t)stackHint - (intptr_t)regs.rsp;
				if (stackDiff >= 0 && stackDiff < nearest) {
#else
	#error Unsupported architecture
				if (true) {
#endif
					chosenId = id;
					nearest = stackDiff;
				}

				// this is critical: we're tracing a process but cannot detach from it, and it'll not run normally.
				if (ptrace(PTRACE_DETACH, id, 0, 0) == -1) {
					throw std::system_error(errno, std::generic_category(), "Failed to detach from process.");
				}
			}

			_tid = chosenId;
		}
	}

	if (_tid == -1) {
		throw std::system_error(ESRCH, std::generic_category(), "Failed to find thread ID within darlingserver's namespace");
	}

	// NOTE: it's okay to use raw `this` without a shared pointer because the duct-taped thread will always live for less time than this Thread instance
	_dtapeThread = dtape_thread_create(process->_dtapeTask, _nstid, this);

	threadLog.debug() << "New thread created with ID " << _tid << " and NSID " << _nstid << " for process with ID " << (process ? process->id() : -1) << " and NSID " << (process ? process->nsid() : -1);
};

DarlingServer::Thread::Thread(KernelThreadConstructorTag tag):
	_tid(-1),
	_process(Process::kernelProcess())
{
	static uint64_t kernelThreadIDCounter = DTAPE_KERNEL_THREAD_ID_THRESHOLD;
	static std::mutex kernelThreadIDCounterLock;

	std::unique_lock idLock(kernelThreadIDCounterLock);
	_nstid = kernelThreadIDCounter++;
	if (kernelThreadIDCounter == 0) {
		kernelThreadIDCounter = DTAPE_KERNEL_THREAD_ID_THRESHOLD;
	}
	idLock.unlock();

	_dtapeThread = dtape_thread_create(Process::kernelProcess()->_dtapeTask, _nstid, this);
};

void DarlingServer::Thread::registerWithProcess() {
	std::unique_lock lock(_process->_rwlock);
	_process->_threads[_nstid] = shared_from_this();
};

DarlingServer::Thread::~Thread() noexcept(false) {
	threadLog.debug() << *this << ": thread being destroyed" << threadLog.endLog;

	if (_stack.isValid()) {
		stackPool.free(_stack);
	}

	if (!_process) {
		return;
	}

	std::unique_lock lock(_process->_rwlock);
	auto it = _process->_threads.begin();
	while (it != _process->_threads.end()) {
		if (it->first == _nstid) {
			break;
		}
		++it;
	}
	if (it == _process->_threads.end()) {
		if (_process.get() == Process::kernelProcess().get()) {
			// Kernel-async runners are started without registerWithProcess(),
			// so the kernel process has no table entry to remove for them.
			return;
		}
		throw std::runtime_error("Thread was not registered with Process");
	}
	_process->_threads.erase(it);

	if (_process->_threads.empty()) {
		// if this was the last thread in the process, it has died, so unregister it.
		// this should already be handled by the process' pidfd monitor, but just in case, we also handle it here.
		lock.unlock();
		_process->notifyDead();
	}
};

DarlingServer::Thread::ID DarlingServer::Thread::id() const {
	return _tid;
};

DarlingServer::Thread::NSID DarlingServer::Thread::nsid() const {
	return _nstid;
};

DarlingServer::EternalID DarlingServer::Thread::eternalID() const {
	return _eid;
};

void DarlingServer::Thread::_setEternalID(EternalID eid) {
	_eid = eid;
};

std::shared_ptr<DarlingServer::Process> DarlingServer::Thread::process() const {
	return _process;
};

std::shared_ptr<DarlingServer::Call> DarlingServer::Thread::pendingCall() const {
	std::unique_lock lock(_rwlock);
	return _pendingCall;
};

void DarlingServer::Thread::setPendingCall(std::shared_ptr<Call> newPendingCall) {
	std::unique_lock lock(_rwlock);
	if (newPendingCall && _pendingCall) {
		if (newPendingCall->number() == Call::Number::InterruptEnter) {
			// InterruptEnter calls can occur after we receive a call but before we start processing it,
			// so we need to handle this case gracefully. we do so by saving the interrupt and scheduling
			// it to be processed once the pending call becomes active and suspends or exits.
			_pendingInterrupts.push(newPendingCall);
			return;
		} else {
            // Hold _rwlock throughout: neither call nor interrupt state may change.
            const auto now = std::chrono::steady_clock::now();
            threadLog.warning() << "pending-call-overwrite pid=" << _process->id()
                << " darwin_pid=" << _process->nsid() << " tid=" << _tid
                << " darwin_tid=" << _nstid << " lifetime=" << _eid
                << " interrupt_active=" << !_interrupts.empty()
                << " interrupt_depth=" << _interrupts.size()
                << " interrupted_for_signal=" << _interruptedForSignal
                << " pending_interrupts=" << _pendingInterrupts.size()
                << " running=" << _running << " suspended=" << _suspended
                << " dead=" << _dead << " terminating=" << _terminating
                << " active_call=" << (_activeCall ? static_cast<int>(_activeCall->number()) : -1)
                << threadLog.endLog;
            const auto emit = [&](const char* role, const std::shared_ptr<Call>& call) {
                const auto& header = call->diagnosticHeader();
                threadLog.warning() << "pending-call-overwrite " << role
                    << " number=" << static_cast<unsigned>(call->number())
                    << " name=" << Call::callNumberToString(call->number())
                    << " age_us=" << std::chrono::duration_cast<std::chrono::microseconds>(now - call->diagnosticCreated()).count()
                    << " request_pid=" << header.pid << " request_tid=" << header.tid
                    << " object=" << call.get() << threadLog.endLog;
            };
            emit("existing", _pendingCall);
            emit("incoming", newPendingCall);
            _recordReply("pending-call-overwrite");
            _replyEvents.dump([&](const std::string& line){threadLog.warning()<<line<<threadLog.endLog;});
            SavedReplyCapture::dumpUnowned([&](const std::string& line){threadLog.warning()<<line<<threadLog.endLog;});
			throw std::runtime_error("Thread's pending call overwritten while active");
		}
	}
	_pendingCall = newPendingCall;
};

bool DarlingServer::Thread::attachRpcRingLane(const std::shared_ptr<RpcRingLane>& lane) {
	std::unique_lock lock(_rwlock);
	if (_dead || _rpcRingLane) {
		return false;
	}
	_rpcRingLane = lane;
	return true;
}

bool DarlingServer::Thread::armRingCall(const std::shared_ptr<Call>& call, const std::shared_ptr<RpcRingLane>& lane) {
	std::unique_lock lock(_rwlock);
	if (_dead || _rpcRingLane != lane || _activeCall || _pendingCall || _interruptedForSignal || _deferReplyForS2C) {
		return false;
	}
	_pendingCall = call;
	return true;
}

void DarlingServer::Thread::dropRpcRingLane(const RpcRingLane* expected) {
	std::shared_ptr<RpcRingLane> lane;
	{
		std::unique_lock lock(_rwlock);
		if (expected && _rpcRingLane.get() != expected) {
			return;
		}
		lane = std::move(_rpcRingLane);
	}
	if (lane) {
		lane->shutDown();
	}
}

std::shared_ptr<DarlingServer::Call> DarlingServer::Thread::activeCall() const {
	std::unique_lock lock(_rwlock);
	return _activeCall;
};

void DarlingServer::Thread::_deactivateCallLocked(std::shared_ptr<Call> expectedCall) {
	if ((_interruptedForSignal ? _interrupts.top().interruptedCall : _activeCall).get() != expectedCall.get()) {
		throw std::runtime_error("Upon deactivating the active call found active/interrupted call != expected call");
	}
	(_interruptedForSignal ? _interrupts.top().interruptedCall : _activeCall) = nullptr;
};

void DarlingServer::Thread::deactivateCall(std::shared_ptr<Call> expectedCall) {
	std::unique_lock lock(_rwlock);
	_deactivateCallLocked(expectedCall);
};

std::shared_ptr<DarlingServer::Call> DarlingServer::Thread::deactivateCallRaw(const Call* expectedCall) {
	std::unique_lock lock(_rwlock);
	auto& slot = _interruptedForSignal ? _interrupts.top().interruptedCall : _activeCall;
	if (slot.get() != expectedCall) {
		throw std::runtime_error("Upon deactivating the active call found active/interrupted call != expected call");
	}
	std::shared_ptr<Call> released = std::move(slot);
	return released;
};

bool DarlingServer::Thread::trySetInlineCall(std::shared_ptr<Call> newPendingCall) {
	std::unique_lock lock(_rwlock);
	if (!newPendingCall || _pendingCall || _activeCall || _suspended ||
		!_interrupts.empty() || _pendingCallOverride || _dead || _terminating) {
		return false;
	}
	_pendingCall = std::move(newPendingCall);
	return true;
};

DarlingServer::Address DarlingServer::Thread::address() const {
	std::unique_lock lock(_rwlock);
	return _address;
};

void DarlingServer::Thread::setAddress(Address address) {
	std::unique_lock lock(_rwlock);
	_address = address;
};

void DarlingServer::Thread::setThreadHandles(uintptr_t pthreadHandle, uintptr_t dispatchQueueAddress) {
	dtape_thread_set_handles(_dtapeThread, pthreadHandle, dispatchQueueAddress);
};

bool DarlingServer::Thread::waitingForReply() const {
	std::unique_lock lock(_rwlock);
	return !!_activeCall;
};

/*
 * IMPORTANT
 * ===
 *
 * The way that microthread handling/switching is done here is... not pretty, to say the least.
 * The problem is that, in order to use XNU's Mach IPC code, we need a way to interrupt execution of a "thread" and then resume from the same point.
 * Actual threads are too heavyweight, so instead we use our own form of microthreads with cooperative multitasking.
 * Using actual threads for each managed thread would be much simpler and far less hacky, but far more resource-intensive.
 */

static const auto microthreadLog = DarlingServer::Log("microthread");

// a call of this thread's threw: nothing above the call would catch it, and std::terminate would end the server (and
// with it every process). The call's process is ended instead, and said in the log. The reply can't be made up: each
// call's has its own shape, and one may already have been sent.
static void callThrew(DarlingServer::Thread* self, const char* what) {
	auto process = self->process();
	threadLog.error() << *self << ": a call threw (" << what << "); its process is ended, not the server" << threadLog.endLog;
	if (process && process != DarlingServer::Process::kernelProcess()) {
		kill(process->id(), SIGKILL);
	}
};

static bool processCallSafely(DarlingServer::Thread* self, DarlingServer::Call* call, bool tryOnly = false) {
	try {
		if (tryOnly) return DarlingServer::Call::tryProcessCallInline(self, call);
		call->processCall();
	} catch (const std::exception& e) {
		callThrew(self, e.what());
	} catch (...) {
		callThrew(self, "(not a std::exception)");
	}
	return true; // Never replay a call that threw after committing.
};

// this runs in the context of the microthread (i.e. with the microthread's stack active)
void DarlingServer::Thread::microthreadWorker() {
#if DSERVER_ASAN
	__sanitizer_finish_switch_fiber(nullptr, &asanOldStackBottom, &asanOldStackSize);
#endif

	processCallSafely(currentThreadVar.get(), currentThreadVar->_activeCall.get());

#ifdef __x86_64__
	auto& curThread = xsimCurrentThreadVar();
	if (curThread->_handlingInterruptedCall) {
		curThread->_didSyscallReturnDuringInterrupt = true;
#if DSERVER_ASAN
		__sanitizer_start_switch_fiber(NULL, curThread->_stack.base, curThread->_stack.size);
#endif
		xsim_fiber_jump(&curThread->_syscallReturnHereDuringInterrupt);
	} else {
#if DSERVER_ASAN
		__sanitizer_start_switch_fiber(NULL, asanOldStackBottom, asanOldStackSize);
#endif
		xsim_fiber_jump(xsimBackToThreadTopContext());
	}
#else
	if (currentThreadVar->_handlingInterruptedCall) {
		currentThreadVar->_didSyscallReturnDuringInterrupt = true;
#if DSERVER_ASAN
		__sanitizer_start_switch_fiber(NULL, currentThreadVar->_stack.base, currentThreadVar->_stack.size);
#endif
		setcontext(&currentThreadVar->_syscallReturnHereDuringInterrupt);
	} else {
#if DSERVER_ASAN
		// we're exiting normally, so we might not re-enter this microthread; tell ASAN to drop the fake stack
		__sanitizer_start_switch_fiber(NULL, asanOldStackBottom, asanOldStackSize);
#endif

		setcontext(&backToThreadTopContext);
	}
#endif
	__builtin_unreachable();
};

void DarlingServer::Thread::microthreadContinuation() {
#if DSERVER_ASAN
	__sanitizer_finish_switch_fiber(nullptr, &asanOldStackBottom, &asanOldStackSize);
#endif

	// A continuation can itself park on a lock. Its captures must travel
	// with the live stack across worker reuse, migration and interrupts.
	auto* self = currentThreadVar.get();
	self->_currentContinuation = std::move(self->_continuationCallback);
	if (self->_currentContinuation) {
		try {
			self->_currentContinuation();
		} catch (const std::exception& e) {
			callThrew(self, e.what());
		} catch (...) {
			callThrew(self, "(not a std::exception)");
		}
	}

#ifdef __x86_64__
	auto& curThread = xsimCurrentThreadVar();
	if (curThread->_handlingInterruptedCall) {
		curThread->_didSyscallReturnDuringInterrupt = true;
#if DSERVER_ASAN
		__sanitizer_start_switch_fiber(NULL, curThread->_stack.base, curThread->_stack.size);
#endif
		xsim_fiber_jump(&curThread->_syscallReturnHereDuringInterrupt);
	} else {
#if DSERVER_ASAN
		__sanitizer_start_switch_fiber(NULL, asanOldStackBottom, asanOldStackSize);
#endif
		xsim_fiber_jump(xsimBackToThreadTopContext());
	}
#else
	if (currentThreadVar->_handlingInterruptedCall) {
		currentThreadVar->_didSyscallReturnDuringInterrupt = true;
#if DSERVER_ASAN
		__sanitizer_start_switch_fiber(NULL, currentThreadVar->_stack.base, currentThreadVar->_stack.size);
#endif
		setcontext(&currentThreadVar->_syscallReturnHereDuringInterrupt);
	} else {
#if DSERVER_ASAN
		// see microthread()
		__sanitizer_start_switch_fiber(NULL, asanOldStackBottom, asanOldStackSize);
#endif
		setcontext(&backToThreadTopContext);
	}
#endif
	__builtin_unreachable();
};

void DarlingServer::Thread::runInline(const std::function<void()>& work) {
	assert(!currentThreadVar && !inlineCallActive);
	inlineCallActive = true;
	try {
		work();
	} catch (...) {
		inlineCallActive = false;
		throw;
	}
	inlineCallActive = false;
};

void DarlingServer::Thread::doWork() {
	// NOTE: this method MUST NOT use any local variables that require destructors.
	//       this method is actually major UB because the compiler is free to do whatever it likes with the stack,
	//       but we know what reasonable compilers (i.e. GCC and Clang) do with it and we're specifically targeting Clang, so it's okay for us.

	Log::ensureCrashStack();
	_rwlock.lock();

	if (_deferralState != DeferralState::NotDeferred) {
		microthreadLog.debug() << _tid << "(" << _nstid << "): execution was deferred" << microthreadLog.endLog;
		_deferralState = DeferralState::DeferredPending;
		_rwlock.unlock();
		return;
	}

	if (_running) {
		// this is probably an error
		microthreadLog.warning() << _tid << "(" << _nstid << "): attempt to re-run already running microthread on another thread" << microthreadLog.endLog;
		_rwlock.unlock();
		return;
	}

	StackPool::Stack retiredStack{};
	bool notifyRunning = false;
	bool runInline = false, canProbe = false;
	if (_terminating) {
		goto doneWorking;
	}

	if (_dead && !_activeCall) {
		// should be impossible, since this should be handled in `notifyDead`, but just in case
		_terminating = true;
		goto doneWorking;
	}

	_running = true;
	currentThreadVar = shared_from_this();
	_syncDtapeCurrentCache(this);
	dtape_thread_entering(_dtapeThread);

	returningToThreadTop = false;
	notifyRunning = _runningWaiters.load(std::memory_order_seq_cst) > 0;
	canProbe = !_suspended && !_continuationCallback && !_stack.isValid() &&
		_interrupts.empty() && !_pendingCallOverride && _pendingCall && !_activeCall &&
		_pendingCall->number() != Call::Number::InterruptEnter;
	runInline = canProbe && isInlineSafeCall(_pendingCall->number());
	tlsWorkStatsActive = Call::callStatsEnabled();
	if (tlsWorkStatsActive) {
		tlsWorkStartNs = xsimMonoNs();
		tlsWorkIsInline = runInline;
		tlsWorkIsKernel = (_process && _process->id() < 0);
		tlsWorkLinuxPid = _process ? _process->id() : -1;
		tlsWorkDarwinPid = _process ? _process->nsid() : -1;
		tlsWorkIsResume = _suspended && (_pendingCallOverride || !_pendingCall || _activeCall);
		if (!tlsWorkIsResume) {
			tlsWorkCallNum = _pendingCall ? static_cast<uint32_t>(_pendingCall->number()) : 0U;
		} else {
			tlsWorkCallNum = _activeCall ? static_cast<uint32_t>(_activeCall->number()) : 0U;
		}
	}

#ifdef __x86_64__
	xsim_fiber_save(&backToThreadTopContext);
#else
	getcontext(&backToThreadTopContext);
#endif

	if (returningToThreadTop) {
		// someone jumped back to the top of the microthread
		// (that means either the microthread has been suspended or it has finished)

#if DSERVER_ASAN
		__sanitizer_finish_switch_fiber(asanOldFakeStack, &asanOldStackBottom, &asanOldStackSize);
		asanOldFakeStack = nullptr;
#endif

		_rwlock.lock();

		if (!_suspended || _continuationCallback) {
			// we discard the old stack when either:
			//   * we exit normally (i.e. without suspending); this includes syscall returns.
			//   * or when we suspend with a continuation callback.
			retiredStack = std::exchange(_stack, StackPool::Stack{});
			_currentContinuation = nullptr;
		}

		//microthreadLog.debug() << _tid << "(" << _nstid << "): microthread returned to top" << microthreadLog.endLog;
		goto doneWorking;
	} else {
		returningToThreadTop = true;
		if (notifyRunning) _runningCondvar.notify_all();

		if (canProbe) {
			_activeCall = std::move(_pendingCall);
			_activeCallSinceNs = Server::monotonicNs();
			if (_activeCall->profile.decode) _activeCall->profile.start(RpcProfile::now());
			_rwlock.unlock();
			inlineCallActive = true;
			const bool completed = processCallSafely(this, _activeCall.get(), !runInline);
			inlineCallActive = false;
			if (!completed) goto startNewCall;
			tlsWorkIsInline = true;
			_rwlock.lock();
			if (!_continuationCallback) goto doneWorking;
			// Abort cleanup deferred the reply. Finish it on a real stack.
			tlsWorkIsInline = false;
		}

		if (!_pendingCallOverride && _pendingCall && _pendingCall->number() == Call::Number::InterruptEnter) {
			_interrupts.emplace();
			_interrupts.top().savedStack = _stack;
			// Taking the signal lock can itself park InterruptEnter and
			// overwrite the resume context of the interrupted stack.
			if (_stack.isValid()) {
				_interrupts.top().savedResume = _resumeContext;
#if DSERVER_ASAN
				_interrupts.top().savedFakeStack = std::exchange(_asanFakeStack, nullptr);
#endif
			}
			// Keep an executing std::function in place. A parked lambda may
			// still refer to captures stored inside that very object.
			_stack = StackPool::Stack();
			_interruptedContinuation = std::move(_continuationCallback);
			_interrupts.top().interruptedCall = _activeCall;
			_interrupts.top().interruptedCallSinceNs = _activeCallSinceNs;
			_activeCall = nullptr;
            _recordReply("interrupt-push");
		}

		if (_continuationCallback && _pendingCall && !_activeCall && !_pendingCallOverride) {
			// A stale continuation has no call to resume or reply to.
			_continuationCallback = nullptr;
		}

		// An ordinary RPC can arrive before a blocked RPC has completed. Keep
		// that request pending and resume its active predecessor first. The
		// XNU wait gate decides whether it can finish or must park again;
		// arrival of another RPC is not itself a wake. This also preserves a
		// continuation that re-parked on a live stack after a spurious resume.
		if (_suspended && (_pendingCallOverride || !_pendingCall || _activeCall)) {
			if (_pendingCallOverride) {
				microthreadLog.info() << _tid << "(" << _nstid << "): thread was suspended with a pending call override and is now resuming with a pending call" << microthreadLog.endLog;
			}
			// we were in the middle of processing a call and we need to resume now
			_suspended = false;
#ifndef __x86_64__
			_resumeContext.uc_link = &backToThreadTopContext;
#endif
			_rwlock.unlock();

			if (_continuationCallback) {
				// for continuations, we discard the old stack and start with a new one
				assert(!_stack.isValid());
				stackPool.allocate(_stack);

#ifdef __x86_64__
				xsim_fiber_make(&_resumeContext, _stack.base, _stack.size, microthreadContinuation);
#else
				// we also ahve to set up the resume context properly with the new stack
				_resumeContext.uc_stack.ss_sp = _stack.base;
				_resumeContext.uc_stack.ss_size = _stack.size;
				_resumeContext.uc_stack.ss_flags = 0;
				_resumeContext.uc_link = &backToThreadTopContext;
				makecontext(&_resumeContext, microthreadContinuation, 0);
#endif
			} else {
				// otherwise, we expect to have a valid stack to continue where we left off
				assert(_stack.isValid());
			}

#if DSERVER_ASAN
			const auto& destination = _handlingInterruptedCall ? _interrupts.top().savedStack : _stack;
			__sanitizer_start_switch_fiber(&asanOldFakeStack, destination.base, destination.size);
#endif

#ifdef __x86_64__
			xsim_fiber_jump(&_resumeContext);
#else
			setcontext(&_resumeContext);
#endif
		} else {
			if (!_pendingCall) {
				// if we don't actually have a pending call, we have nothing to do
				tlsWorkStatsActive = false;
				goto doneWorking;
			}
			_suspended = false;
			_activeCall = std::move(_pendingCall);
			_activeCallSinceNs = Server::monotonicNs();
			if (_activeCall->profile.decode) _activeCall->profile.start(RpcProfile::now());
			_rwlock.unlock();

startNewCall:
			// we might've had a valid stack if we're overwriting a previous suspension, so handle that.
			if (_stack.isValid()) {
				_blockingWork.reset();
				_currentContinuation = nullptr;
				stackPool.free(_stack);
			}

			stackPool.allocate(_stack);

#ifdef __x86_64__
			XsimFiberContext newContext;
			xsim_fiber_make(&newContext, _stack.base, _stack.size, microthreadWorker);

#if DSERVER_ASAN
			__sanitizer_start_switch_fiber(&asanOldFakeStack, _stack.base, _stack.size);
#endif

			xsim_fiber_jump(&newContext);
#else
			ucontext_t newContext;
			getcontext(&newContext);
			newContext.uc_stack.ss_sp = _stack.base;
			newContext.uc_stack.ss_size = _stack.size;
			newContext.uc_stack.ss_flags = 0;
			newContext.uc_link = &backToThreadTopContext;
			makecontext(&newContext, microthreadWorker, 0);

#if DSERVER_ASAN
			__sanitizer_start_switch_fiber(&asanOldFakeStack, _stack.base, _stack.size);
#endif

			setcontext(&newContext);
#endif
		}

		// inform the compiler that it shouldn't do anything that would live past the setcontext calls
		__builtin_unreachable();
	}

doneWorking:
	// we must be holding `_rwlock` when we get here
	if (_running && tlsWorkStatsActive) {
		tlsWorkStatsActive = false;
		Call::recordCallExecStats(
			tlsWorkCallNum,
			xsimMonoNs() - tlsWorkStartNs,
			tlsWorkIsInline,
			tlsWorkIsKernel,
			tlsWorkIsResume,
			tlsWorkLinuxPid,
			tlsWorkDarwinPid
		);
	}
	tlsWorkStatsActive = false;
	if (_running) {
		dtape_thread_exiting(_dtapeThread);
		currentThreadVar = nullptr;
		_syncDtapeCurrentCache(nullptr);
		_running = false;
	}
	bool canRelease = false;
	if (_dead) {
		threadLog.debug() << *this << ": dead thread returning. active call? " << (!!_activeCall ? "true" : "false") << " terminating? " << (_terminating ? "true" : "false") << threadLog.endLog;
	}
	if (_dead && !_activeCall && !_terminating) {
		// this is the case when `notifyDead` notified us we were dead
		// but we had an active call and had to finish it first
		_terminating = true;
		canRelease = true;
	}
	const bool notifyWaiters = _runningWaiters.load(std::memory_order_seq_cst) > 0;
	bool notifyDeadAfterUnlock = _terminating && !_dead;
	if (notifyDeadAfterUnlock) {
		// this will not destroy our thread immediately;
		// the worker thread invoker still holds a reference on us
		_rwlock.unlock();
	} else {
		// if we have any pending interrupts, schedule them to be processed now
		// (we've just finished or suspended a call, so now's the time to handle interrupts)
		if (!_terminating && !_dead && !_pendingInterrupts.empty()) {
			if (_pendingCall) {
				throw std::runtime_error("Need to schedule interrupt for processing, but thread has pending call");
			}

			_pendingCall = _pendingInterrupts.front();
			_pendingInterrupts.pop();

			Server::sharedInstance().scheduleThread(shared_from_this());
		} else if (!_terminating && !_dead && !_suspended && !_activeCall && _pendingCall) {
			// Its earlier dispatch may have only re-parked the active wait (or
			// observed _running). Publish a fresh dispatch after that call exits.
			Server::sharedInstance().scheduleThread(shared_from_this());
		}

		_rwlock.unlock();
	}
	if (unlockMeWhenSuspending) {
		libsimple_lock_unlock(unlockMeWhenSuspending);
		unlockMeWhenSuspending = nullptr;
	}
	if (retiredStack.isValid()) stackPool.free(retiredStack);
	/* A waker can hold the XNU thread lock while awaiting the handed-off
	 * publication lock. Release that lock before death takes the XNU lock. */
	if (notifyDeadAfterUnlock) {
		notifyDead();
	}
	if (notifyWaiters) {
		_runningCondvar.notify_all();
	}
	if (canRelease) {
		_scheduleRelease();
	}
	return;
};

void DarlingServer::Thread::suspend(std::function<void()> continuationCallback, libsimple_lock_t* unlockMe) {
	if (inlineCallActive) {
		throw std::runtime_error("Attempt to suspend during inline call");
	}
	if (this != currentThreadVar.get()) {
		throw std::runtime_error("Attempt to suspend thread other than current thread");
	}

	if (interruptDisableCount > 0) {
		throw std::runtime_error("Attempt to suspend thread while interrupts disabled");
	}

	// A wait with a continuation gives up `_stack`. While a signal interrupts a call, that is the stack on which the signal
	// is handled, and the call ends by jumping back to it. So keep the stacks: our caller runs the continuation itself
	// when we return (see thread_block_parameter()).
	if (_interruptedForSignal) {
		continuationCallback = nullptr;
	}

	_rwlock.lock();
	_suspended = true;
	_rwlock.unlock();

	unlockMeWhenSuspending = unlockMe;

#ifdef __x86_64__
	xsim_fiber_save(&_resumeContext);
#else
	getcontext(&_resumeContext);
#endif

	_rwlock.lock();
	if (_suspended) {
		if (continuationCallback) {
			// The discarded stack will not unwind the callback argument.
			_continuationCallback = std::move(continuationCallback);
		}
		// jump back to the top of the microthread
		_rwlock.unlock();

#if DSERVER_ASAN
		// if we have a continuation, we don't expect to come back here
		__sanitizer_start_switch_fiber((_continuationCallback) ? nullptr : &_asanFakeStack, asanOldStackBottom, asanOldStackSize);
#endif

#ifdef __x86_64__
		xsim_fiber_jump(xsimBackToThreadTopContext());
#else
		setcontext(&backToThreadTopContext);
#endif
		__builtin_unreachable();
	} else {
		// we've been resumed

		// make sure we don't have a continuation when we get here;
		// if we do, that means that doWork() failed to do its job for the continuation case
		assert(!_continuationCallback);

		_rwlock.unlock();

#if DSERVER_ASAN
		// The first jump from InterruptEnter comes from a second fiber,
		// not the scheduler. Preserve the host stack for the next yield.
		const void* previous;
		size_t size;
		__sanitizer_finish_switch_fiber(_asanFakeStack, &previous, &size);
		if (!_handlingInterruptedCall || previous != _stack.base) {
			asanOldStackBottom = previous;
			asanOldStackSize = size;
		}
		_asanFakeStack = nullptr;
#endif
	}
};

void DarlingServer::Thread::resume() {
	// The suspend hook parks the impersonating kernel runner, but XNU
	// records the client in its wait queues. Wake the executor as well as
	// preserving any wake due to the deferred client's own outstanding wait.
	std::shared_ptr<Thread> executor;
	bool suspended;
	{
		std::unique_lock lock(_rwlock);
		executor = _impersonator.lock();
		suspended = _suspended;
	}
	if (executor) {
		executor->resume();
	}
	if (suspended) {
		Server::sharedInstance().scheduleThread(shared_from_this());
	}
};

// The last reference to a duct-taped thread can only be dropped by a microthread, so a kernel microthread does it.
static void releaseDuctTapeThreadLater(dtape_thread_t* thread) {
	DarlingServer::Thread::kernelAsync([thread]() {
		dtape_thread_release(thread);
	});
};

void DarlingServer::Thread::terminate() {
	if (_process) {
		if (_process.get() != Process::kernelProcess().get()) {
			throw std::runtime_error("terminate() called on non-kernel thread");
		}
	} else {
		throw std::runtime_error("terminate() called on non-kernel thread");
	}

	_rwlock.lock();
	_terminating = true;

	if (currentThreadVar.get() == this) {
		// if it's the current thread, just suspend it;
		// when we return to the "top" of the microthread,
		// doWork() will see that it's terminating and clean up
		_rwlock.unlock();
		suspend();
		throw std::runtime_error("terminate() on current kernel thread returned");
	} else {
		// if it's not the current thread and it's not currently running, just tell it died;
		// it should die once the caller releases their reference(s) on us
		if (!_running) {
			_rwlock.unlock();
			notifyDead();
		} else {
			// otherwise, if it IS running, once it returns to the microthread "top" and sees `_terminating = true`, it'll unregister itself
			//
			// if it is currently parked in a duct-taped wait, XNU
			// thread_terminate_internal (osfmk/kern/thread_act.c:260-266)
			// aborts that wait with THREAD_INTERRUPTED; do the same and
			// resume the microthread so it can unwind to the "top" and
			// observe `_terminating` instead of staying parked (or being
			// resumed later without a published wait result).
			// The abort already lets it run and end on another worker, so hold on to the duct-taped thread meanwhile.
			dtape_thread_t* parked = _suspended ? _dtapeThread : nullptr;
			if (parked) {
				dtape_thread_retain(parked);
			}
			_rwlock.unlock();

			if (parked) {
				dtape_thread_abort_wait(parked);
				resume();
				releaseDuctTapeThreadLater(parked);
			}
		}
	}
};

std::shared_ptr<DarlingServer::Thread> DarlingServer::Thread::currentThread() {
	return currentThreadVar;
};

dtape_thread_t* DarlingServer::Thread::currentDtapeThread() {
	return dtape_tls_current_thread;
};

dtape_task_t* DarlingServer::Thread::currentDtapeTask() {
	if (xsimCachedDtapeTask) {
		return xsimCachedDtapeTask;
	}
	if (!dtape_tls_current_thread) {
		return nullptr;
	}
	if (auto th = currentThreadVar) {
		if (auto fake = th->impersonatingThread()) {
			th = fake;
		}
		if (auto proc = th->process()) {
			xsimCachedDtapeTask = proc->_dtapeTask;
			return xsimCachedDtapeTask;
		}
	}
	return nullptr;
};

void DarlingServer::Thread::refreshCurrentDtapeCache() {
	_syncDtapeCurrentCache(currentThreadVar.get());
};

void DarlingServer::Thread::setupKernelThread(std::function<void()> startupCallback) {
	std::unique_lock lock(_rwlock);
	_continuationCallback = startupCallback;
	_suspended = true;
#ifdef __x86_64__
	memset(&_resumeContext, 0, sizeof(_resumeContext));
#else
	getcontext(&_resumeContext);
#endif
};

void DarlingServer::Thread::startKernelThread(std::function<void()> startupCallback) {
	setupKernelThread(startupCallback);
	resume();
};

void DarlingServer::Thread::impersonate(std::shared_ptr<Thread> thread) {
	std::shared_ptr<Thread> oldThread;

	if (thread) {
		// prevent the thread from running while we're impersonating it
		// FIXME: this may lead to blocking natively while we're on a microthread.
		//        we would prefer to block using duct-taped facilities instead.
		bool notifyTarget = false;
		{
			std::unique_lock lock(thread->_rwlock);
			thread->_deferLocked(true, lock);
			thread->_impersonator = shared_from_this();
			thread->_running = true;
			notifyTarget = thread->_runningWaiters.load(std::memory_order_seq_cst) > 0;
		}
		if (notifyTarget) {
			thread->_runningCondvar.notify_all();
		}
	}

	{
		std::unique_lock lock(_rwlock);
		oldThread = _impersonating;
		_impersonating = thread;
		if (this == currentThreadVar.get()) {
			_syncDtapeCurrentCache(this);
		}
	}

	if (oldThread) {
		bool notifyOld = false;
		{
			std::unique_lock lock(oldThread->_rwlock);
			oldThread->_impersonator.reset();
			oldThread->_running = false;
			oldThread->_undeferLocked(lock);
			notifyOld = oldThread->_runningWaiters.load(std::memory_order_seq_cst) > 0;
		}
		if (notifyOld) {
			oldThread->_runningCondvar.notify_all();
		}
	}
};

std::shared_ptr<DarlingServer::Thread> DarlingServer::Thread::impersonatingThread() const {
	std::unique_lock lock(_rwlock);
	return _impersonating;
};

void DarlingServer::Thread::interruptDisable() {
	++interruptDisableCount;
};

void DarlingServer::Thread::interruptEnable() {
	if (interruptDisableCount-- == 0) {
		throw std::runtime_error("interruptEnable() called when already enabled");
	}
};

void DarlingServer::Thread::syscallReturn(int resultCode) {
	if (!currentThreadVar) {
		throw std::runtime_error("syscallReturn() called with no current thread");
	}

	{
		auto call = (currentThreadVar->_interruptedForSignal) ? currentThreadVar->_interrupts.top().interruptedCall : currentThreadVar->_activeCall;
		if (!call || !call->isXNUTrap()) {
			throw std::runtime_error("Attempt to return from syscall on thread with no active syscall");
		}
		if (call->isBSDTrap()) {
			call->sendBSDReply(resultCode, currentThreadVar->_bsdReturnValue);
		} else {
			call->sendBasicReply(resultCode);
		}
	}

	if (inlineCallActive) {
		return;
	}

#ifdef __x86_64__
	auto& curThread = xsimCurrentThreadVar();
	if (curThread->_interruptedForSignal) {
		curThread->_didSyscallReturnDuringInterrupt = true;
#if DSERVER_ASAN
		if (curThread->_handlingInterruptedCall) {
			__sanitizer_start_switch_fiber(nullptr, curThread->_stack.base, curThread->_stack.size);
		}
#endif
		xsim_fiber_jump(&curThread->_syscallReturnHereDuringInterrupt);
		__builtin_unreachable();
	}

	// jump back to the top of the thread
#if DSERVER_ASAN
	__sanitizer_start_switch_fiber(nullptr, asanOldStackBottom, asanOldStackSize);
#endif
	xsim_fiber_jump(xsimBackToThreadTopContext());
#else
	if (currentThreadVar->_interruptedForSignal) {
		currentThreadVar->_didSyscallReturnDuringInterrupt = true;
#if DSERVER_ASAN
		if (currentThreadVar->_handlingInterruptedCall) {
			__sanitizer_start_switch_fiber(nullptr, currentThreadVar->_stack.base, currentThreadVar->_stack.size);
		}
#endif
		setcontext(&currentThreadVar->_syscallReturnHereDuringInterrupt);
		__builtin_unreachable();
	}

	// jump back to the top of the thread
#if DSERVER_ASAN
	__sanitizer_start_switch_fiber(nullptr, asanOldStackBottom, asanOldStackSize);
#endif
	setcontext(&backToThreadTopContext);
#endif
	__builtin_unreachable();
};

static std::queue<std::function<void()>> kernelAsyncRunnerQueue;

// we have to use a regular lock here because it needs to be lockable from both a microthread and normal thread context.
// additionally, it's only locked for brief periods.
//
// we use libsimple_lock_t so we can pass it to `suspend` to unlock it after suspending.
// XXX: we could use a std::mutex if we add an overload to `suspend` for it.
static libsimple_lock_t kernelAsyncRunnerQueueLock;
static std::queue<std::shared_ptr<DarlingServer::Thread>> kernelAsyncWaiters;
static uint64_t kernelAsyncRunnersAvailable = 0;
static std::vector<std::shared_ptr<DarlingServer::Thread>> permanentKernelAsyncRunners;

#define MAX_PERMANENT_KERNEL_RUNNERS 32

static void kernelAsyncRunnerThreadWorker(bool permanent, std::shared_ptr<DarlingServer::Thread> self) {
	bool counted = true;
	do {
		libsimple_lock_lock(&kernelAsyncRunnerQueueLock);
		if (!counted) {
			++kernelAsyncRunnersAvailable;
			counted = true;
		}

		while (kernelAsyncRunnerQueue.empty() && permanent) {
			kernelAsyncWaiters.push(self);
			self->suspend(nullptr, &kernelAsyncRunnerQueueLock);
			libsimple_lock_lock(&kernelAsyncRunnerQueueLock);
		}

		if (kernelAsyncRunnerQueue.empty()) {
			--kernelAsyncRunnersAvailable;
			counted = false;
			libsimple_lock_unlock(&kernelAsyncRunnerQueueLock);
			break;
		}

		// we're going to perform some work; we're no longer available
		--kernelAsyncRunnersAvailable;
		counted = false;

		auto func = std::move(kernelAsyncRunnerQueue.front());
		kernelAsyncRunnerQueue.pop();

		libsimple_lock_unlock(&kernelAsyncRunnerQueueLock);

		// perform the work. Nothing above would catch an exception, and std::terminate() would end the server.
		try {
			func();
		} catch (const std::exception& e) {
			threadLog.error() << "Kernel work threw (" << e.what() << "); dropped" << threadLog.endLog;
		} catch (...) {
			threadLog.error() << "Kernel work threw (not a std::exception); dropped" << threadLog.endLog;
		}
	} while (permanent);

	self = nullptr;
	// terminate() parks this microthread for good, so this frame is never
	// unwound and a shared_ptr temporary here would never be released. It
	// would be the thread's last reference, pinning the Thread and its stack.
	auto* current = DarlingServer::Thread::currentThread().get();
	current->terminate();
	__builtin_unreachable();
};

void DarlingServer::Thread::kernelAsync(std::function<void()> fn) {
	std::shared_ptr<Thread> wake = nullptr;

	libsimple_lock_lock(&kernelAsyncRunnerQueueLock);
	kernelAsyncRunnerQueue.push(std::move(fn));
	// Available includes parked and newly-woken/spawned runners until they
	// actually dequeue work. Pending jobs already reserve those runners; a
	// later timer must not wait behind a job that can itself block.
	if (!kernelAsyncWaiters.empty()) {
		wake = std::move(kernelAsyncWaiters.front());
		kernelAsyncWaiters.pop();
	} else if (kernelAsyncRunnerQueue.size() > kernelAsyncRunnersAvailable) {
		// There is more pending work than the existing runners can accept.
		// If we have less workers than the max permanent number of workers,
		// let's spawn a permanent worker. otherwise, just spawn a temporary worker.
		++kernelAsyncRunnersAvailable;
		auto thread = std::make_shared<Thread>(KernelThreadConstructorTag());
		auto permanent = permanentKernelAsyncRunners.size() < MAX_PERMANENT_KERNEL_RUNNERS;
		thread->setupKernelThread(std::bind(kernelAsyncRunnerThreadWorker, permanent, thread));
		if (permanent) {
			permanentKernelAsyncRunners.push_back(thread);
		}
		wake = std::move(thread);
	}
	libsimple_lock_unlock(&kernelAsyncRunnerQueueLock);

	if (wake) {
		wake->resume();
	}
};

void DarlingServer::Thread::kernelSync(std::function<void()> fn) {
	std::mutex mutex;
	std::condition_variable condvar;
	bool done = false;
	std::exception_ptr error;

	kernelAsync([&]() {
		// The caller waits for the end of the work, so it also gets its exception.
		try {
			fn();
		} catch (...) {
			error = std::current_exception();
		}

		// The caller owns both objects and may destroy them upon seeing done.
		std::unique_lock lock2(mutex);
		done = true;
		condvar.notify_all();
	});

	{
		std::unique_lock lock(mutex);
		condvar.wait(lock, [&]() {
			return done;
		});
	}

	if (error) {
		std::rethrow_exception(error);
	}
};

static DarlingServer::WorkQueue<std::function<void()>>& blockingWorkQueue() {
	// any number of threads: work that waits (e.g. for a file a guest process serves) must not hold up other work
	static DarlingServer::WorkQueue<std::function<void()>> queue([](std::function<void()> work) {
		work();
	}, /*unlimitedThreads=*/true);
	return queue;
};

void DarlingServer::Thread::runBlocking(std::function<void()> fn) {
	// The queue retains the thread until the native job completes.
	Thread* self = currentThread().get();
	if (!self || inlineCallActive || interruptDisableCount > 0) {
		fn();
		return;
	}

	// shared with the blocking worker rather than kept on our stack, which can be discarded while the work runs
	struct Work {
		std::function<void()> fn;
		libsimple_lock_t gate{};
		bool done = false;
		std::exception_ptr error;
	};
	auto owner = std::make_shared<Work>();
	auto* work = owner.get();
	work->fn = std::move(fn);

	// the gate is held from before the work is queued until we are suspended (the server unlocks it then),
	// so the worker can't miss us when it finishes
	libsimple_lock_lock(&work->gate);
	blockingWorkQueue().push([work = owner, self = self->shared_from_this()]() {
		try {
			work->fn();
		} catch (...) {
			work->error = std::current_exception();
		}
		// Drop captures before signaling completion.
		work->fn = nullptr;
		// with the gate held, we are either suspended below or about to see `done`
		libsimple_lock_lock(&work->gate);
		work->done = true;
		self->resume();
		libsimple_lock_unlock(&work->gate);
	});

	// Keep ownership off the suspended stack: an orphaned call can be
	// discarded without unwinding that stack.
	self->_blockingWork = std::move(owner);
	// stay suspended until the work is done: we may be woken before that (e.g. to handle a signal)
	while (!work->done) {
		self->suspend(nullptr, &work->gate);
		libsimple_lock_lock(&work->gate);
	}
	libsimple_lock_unlock(&work->gate);

	auto error = work->error;
	self->_blockingWork.reset();
	if (error) {
		std::rethrow_exception(error);
	}
};

std::shared_ptr<DarlingServer::Thread> DarlingServer::Thread::threadForPort(uint32_t thread_port) {
	// prevent the target thread from dying by taking the global thread registry lock
	auto registryLock = threadRegistry().scopedLock();

	dtape_thread_t* thread_handle = dtape_thread_for_port(thread_port);
	if (!thread_handle) {
		return nullptr;
	}

	Thread* thread = static_cast<Thread*>(dtape_thread_context(thread_handle));
	if (!thread) {
		return nullptr;
	}

	return thread->shared_from_this();
};

void DarlingServer::Thread::loadStateFromUser(uint64_t threadState, uint64_t floatState) {
	int ret = dtape_thread_load_state_from_user(_dtapeThread, threadState, floatState);
	if (ret != 0) {
		throw std::system_error(-ret, std::generic_category());
	}
};

void DarlingServer::Thread::saveStateToUser(uint64_t threadState, uint64_t floatState) {
	int ret = dtape_thread_save_state_to_user(_dtapeThread, threadState, floatState);
	if (ret != 0) {
		throw std::system_error(-ret, std::generic_category());
	}
};

int DarlingServer::Thread::pendingSignal() const {
	std::unique_lock lock(_rwlock);
	return (_interrupts.empty()) ? 0 : _interrupts.top().signal;
};

int DarlingServer::Thread::setPendingSignal(int signal) {
	std::unique_lock lock(_rwlock);
	if (_interrupts.empty()) {
		// The thread has no signal to replace, as pendingSignal() answers too.
		threadLog.warning() << *this << ": cannot set pending signal " << signal << " without an active interrupt" << threadLog.endLog;
		return 0;
	}
	int pendingSignal = _interrupts.top().signal;
	_interrupts.top().signal = signal;
	return pendingSignal;
};

void DarlingServer::Thread::processSignal(int bsdSignalNumber, int linuxSignalNumber, int senderPid, int code, uintptr_t signalAddress, uintptr_t threadStateAddress, uintptr_t floatStateAddress) {
	loadStateFromUser(threadStateAddress, floatStateAddress);

	{
		std::unique_lock lock(_rwlock);
		if (_interrupts.empty()) {
			throw std::system_error(EINVAL, std::generic_category());
		}
		_interrupts.top().signal = 0;
		_processingSignal = true;
	}

	// Server sends were published at generation, even if delivery was blocked
	// or coalesced. External Linux senders retain the handler-time fallback.
	// Thread-directed SI_TKILL is excluded as in XNU PSIG_THREAD.
	if (bsdSignalNumber > 0 && bsdSignalNumber < 32 &&
	    Xsim::signalNeedsHandlerPublication(code, senderPid, getpid())) {
		_process->_notifyListeningKqchannels(NOTE_SIGNAL, bsdSignalNumber);
	}

	if (code == Xsim::serverSignalCode) {
		code = SI_USER;
	}
	dtape_thread_process_signal(_dtapeThread, bsdSignalNumber, linuxSignalNumber, code, signalAddress);

	// LLDB commonly suspends the thread upon reception of an exception and assumes
	// that the thread will stay suspended after replying to the exception message,
	// until thread_resume() is called.
	dtape_thread_wait_while_user_suspended(_dtapeThread);

	{
		std::unique_lock lock(_rwlock);
		_processingSignal = false;
	}

	saveStateToUser(threadStateAddress, floatStateAddress);
};

void DarlingServer::Thread::handleSignal(int signal) {
	std::unique_lock lock(_rwlock);
	if (_processingSignal) {
		_interrupts.top().signal = signal;
	} else {
		throw std::runtime_error("Attempt to handle signal while not processing signal");
	}
};

void DarlingServer::Thread::setPendingCallOverride(bool pendingCallOverride) {
	std::unique_lock lock(_rwlock);
	_pendingCallOverride = pendingCallOverride;
};

/*
 * server-to-client (S2C) calls are used by darlingserver to invoke certain functions within managed processes
 * for which there is no in-server alterative.
 *
 * for example, memory allocation can only be done by the managed process itself; there is no Linux syscall to allocate memory in another process.
 * therefore, we have to ask the process to do it for us.
 *
 * an alternative to this system is ptrace. we can attach to the managed process and execute any function we like.
 * this is made even easier by the fact that we have our own code in the managed process, meaning we can help out the server by
 * providing thunks for it to execute that already include a debug trap.
 * the problem with this alternative is that there's no good way to tell when the child is done executing the function:
 *   * we could block with waitpid, but then that would block the worker thread for an indeterminate amount of time (and we want to avoid that).
 *   * we could have the main event loop poll periodically, but polling is undesirable.
 * additionally, if someone else is already ptracing that process, we lose the ability to execute code with this approach.
 * therefore, we have this RPC-based system instead.
 *
 * in order to perform an S2C call, however, the target thread MUST be waiting for a message from the server.
 * thus, when we want to perform an S2C call on a thread that isn't waiting for a message, we send it a real-time signal
 * to ask it to execute the S2C call. the signal is handled with the normal wrappers (interrupt_enter and interrupt_exit)
 * to properly handle the case when we may be accidentally interrupting an ongoing call in the thread (since we may have raced
 * with thread trying to perform a server call).
 */

static DarlingServer::Log s2cLog("s2c");

// What the callers of S2C calls and the thread they are made on share. Everyone who waits here holds a reference, so the
// thread can die or exec meanwhile: cancel() then ends the waits, and the last one to leave frees the semaphores.
struct DarlingServer::Thread::S2CChannel {
	// one call at a time
	dtape_semaphore_t* perform;
	// the client answered
	dtape_semaphore_t* reply;
	// the client is in the signal handler and waits for the call
	dtape_semaphore_t* interruptEnter;
	// the client may leave the signal handler
	dtape_semaphore_t* interruptExit;
	std::atomic<bool> cancelled {false};

	std::mutex lock;
	std::optional<Message> received;
	// a caller waits for an answer
	bool replyAwaited = false;
	// a caller gave up on an answer that will still come
	bool replyOwed = false;
	// the client waits in the signal handler until someone lets it go
	bool interruptEntered = false;
	// the errno with which the server dropped the call instead of sending it
	int sendError = 0;
	// callers that gave up before the client reached the signal handler
	size_t interruptsAbandoned = 0;

	explicit S2CChannel(dtape_task_t* task):
		perform(dtape_semaphore_create(task, 1)),
		reply(dtape_semaphore_create(task, 0)),
		interruptEnter(dtape_semaphore_create(task, 0)),
		interruptExit(dtape_semaphore_create(task, 0))
	{};

	~S2CChannel() {
		for (auto semaphore: {perform, reply, interruptEnter, interruptExit}) {
			if (semaphore) {
				dtape_semaphore_destroy(semaphore);
			}
		}
	};

	bool valid() const {
		return perform && reply && interruptEnter && interruptExit;
	};

	void cancel() {
		cancelled = true;
		for (auto semaphore: {perform, reply, interruptEnter, interruptExit}) {
			dtape_semaphore_cancel(semaphore);
		}
	};

	// Takes a count that was or is just being raised. False if the channel was cancelled first.
	bool take(dtape_semaphore_t* semaphore) {
		while (!dtape_semaphore_down_simple(semaphore)) {
			auto current = currentThread();
			if (cancelled || (current && current->isDead())) {
				return false;
			}
		}
		return true;
	};
};

std::shared_ptr<DarlingServer::Thread::S2CChannel> DarlingServer::Thread::_ensureS2CChannel() {
	{
		std::unique_lock lock(_s2cMutex);
		if (_s2cChannel || _s2cRetired) {
			return _s2cChannel;
		}
	}

	std::shared_ptr<dtape_task> task;
	if (auto process = _process) {
		std::shared_lock lock(process->_rwlock);
		if (!process->_dead && process->_dtapeTask) {
			dtape_task_retain(process->_dtapeTask);
			task = {process->_dtapeTask, dtape_task_release};
		}
	}
	if (!task) {
		return nullptr;
	}

	// Creating the semaphores can block, so it must not happen under a lock of ours. Destroying them needs a microthread,
	// and the last reference may go away outside of one.
	std::shared_ptr<S2CChannel> created(new S2CChannel(task.get()), [](S2CChannel* channel) {
		kernelAsync([channel]() {
			delete channel;
		});
	});
	if (!created->valid()) {
		return nullptr;
	}

	std::unique_lock lock(_s2cMutex);
	if (!_s2cChannel && !_s2cRetired) {
		_s2cChannel = created;
	}
	return _s2cChannel;
};

void DarlingServer::Thread::_cancelS2C(bool retire) {
	std::shared_ptr<S2CChannel> channel;
	{
		std::unique_lock lock(_s2cMutex);
		channel = std::move(_s2cChannel);
		_s2cChannel = nullptr;
		_s2cRetired = _s2cRetired || retire;
	}
	if (channel) {
		channel->cancel();
	}
};

void DarlingServer::Thread::_s2cReceiveReply(Message&& reply) {
	std::shared_ptr<S2CChannel> channel;
	{
		std::unique_lock lock(_s2cMutex);
		channel = _s2cChannel;
	}
	if (!channel) {
		s2cLog.warning() << *this << ": Dropping an S2C reply that nobody asked for" << s2cLog.endLog;
		return;
	}

	{
		std::unique_lock lock(channel->lock);
		if (channel->replyOwed) {
			channel->replyOwed = false;
			s2cLog.debug() << *this << ": Dropping the reply to an abandoned S2C call" << s2cLog.endLog;
			return;
		}
		if (!channel->replyAwaited) {
			s2cLog.warning() << *this << ": Dropping an S2C reply that nobody asked for" << s2cLog.endLog;
			return;
		}
		channel->replyAwaited = false;
		channel->received = std::move(reply);
	}
	dtape_semaphore_up(channel->reply);
};

int DarlingServer::Thread::_s2cServeInterrupt() {
	auto channel = _ensureS2CChannel();
	if (!channel) {
		return -ESRCH;
	}

	{
		std::unique_lock lock(channel->lock);
		if (channel->interruptsAbandoned > 0) {
			--channel->interruptsAbandoned;
			return 0;
		}
		channel->interruptEntered = true;
	}
	dtape_semaphore_up(channel->interruptEnter);

	while (!dtape_semaphore_down_simple(channel->interruptExit)) {
		if (channel->cancelled || isDead()) {
			return -ESRCH;
		}
		// Interrupted by another signal. Leave, unless the caller is already letting us go: then take that.
		std::unique_lock lock(channel->lock);
		if (channel->interruptEntered) {
			channel->interruptEntered = false;
			break;
		}
	}
	return 0;
};

std::optional<DarlingServer::Message> DarlingServer::Thread::_s2cPerform(Message&& call, dserver_s2c_msgnum_t expectedReplyNumber, size_t expectedReplySize, int& outErrno) {
	// at least for now, in order to wait for the S2C reply, we need the calling thread to be a microthread,
	// so that waiting on the duct-taped semaphore will work
	if (!currentThread()) {
		throw std::runtime_error("Must be in a microthread (any microthread) to wait for S2C reply");
	}

	// A kernel microthread receiving on behalf of a client thread (Kqchan::MachPort::_read)
	// impersonates that thread. Every duct-taped wait below registers current_thread() as
	// the XNU waiter, and thread_unblock resumes that identity's microthread; an
	// impersonating executor therefore waits as the client and is never woken, because the
	// client's Thread::resume() is a no-op while the client is not suspended. The
	// impersonated thread is also deferred for as long as it is impersonated, so its
	// interrupt-enter and s2c-perform calls could never run either. Hand the impersonation
	// back for the duration of the S2C exchange and take it again before the client thread
	// is released from the S2C interrupt.
	struct ImpersonationHandoff {
		std::shared_ptr<Thread> executor = nullptr;
		std::shared_ptr<Thread> impersonated = nullptr;

		explicit ImpersonationHandoff(const Thread* target) {
			auto current = Thread::currentThread();
			if (!current || current.get() == target) {
				return;
			}
			auto fake = current->impersonatingThread();
			if (!fake) {
				return;
			}
			executor = current;
			impersonated = fake;
			s2cLog.debug() << *executor << ": handing back impersonation of " << *impersonated << " for the S2C call on " << *target << s2cLog.endLog;
			executor->impersonate(nullptr);
		};

		void restore() {
			if (!executor) {
				return;
			}
			s2cLog.debug() << *executor << ": taking back impersonation of " << *impersonated << s2cLog.endLog;
			executor->impersonate(impersonated);
			executor = nullptr;
			impersonated = nullptr;
		};

		~ImpersonationHandoff() {
			restore();
		};

		ImpersonationHandoff(const ImpersonationHandoff&) = delete;
		ImpersonationHandoff& operator=(const ImpersonationHandoff&) = delete;
	} handoff(this);

	auto channel = _ensureS2CChannel();
	if (!channel) {
		outErrno = ESRCH;
		return std::nullopt;
	}

	auto waitError = [&]() {
		return (channel->cancelled || isDead()) ? ESRCH : EINTR;
	};

	// make sure we're the only one performing an S2C call on this thread
	if (!dtape_semaphore_down_simple(channel->perform)) {
		outErrno = waitError();
		return std::nullopt;
	}

	bool usingInterrupt = false;
	bool deferringReply = false;

	// Every way out from here on goes through this.
	auto finish = [&]() {
		if (deferringReply) {
			// if we had replies deferred, now's the time to send them
			std::optional<Message> deferred;
			std::unique_lock lock(_rwlock);
			_deferReplyForS2C = false;
			if (_deferredReply) {
				_recordReply("send-deferred", &*_deferredReply);
				deferred.swap(_deferredReply);
			}
			lock.unlock();
			// not under `_rwlock`: a send can run a message's failure callback
			if (deferred) {
				Server::sharedInstance().sendMessage(std::move(*deferred));
			}
		}

		bool releaseInterrupt = false;
		if (usingInterrupt) {
			std::unique_lock lock(channel->lock);
			releaseInterrupt = std::exchange(channel->interruptEntered, false);
		}

		// allow others to have a chance at performing an S2C call on this thread
		dtape_semaphore_up(channel->perform);

		// Take the impersonation back before the client thread is released from the S2C
		// interrupt, so that it stays deferred while the executor finishes the receive.
		handoff.restore();

		if (releaseInterrupt) {
			// the s2c_perform call is currently waiting for us to finish; let it know that we're done
			s2cLog.debug() << *this << ": Allowing thread to resume from S2C interrupt" << s2cLog.endLog;
			dtape_semaphore_up(channel->interruptExit);
		}
	};
	auto fail = [&](int error) {
		outErrno = error;
		finish();
		return std::nullopt;
	};

	{
		// The client can be interrupted while it serves a call and serve a newer one first, so the replies of two calls
		// cannot be told apart. Don't wait for the old one either: it may only come once our own caller returns.
		std::unique_lock lock(channel->lock);
		if (channel->replyOwed) {
			lock.unlock();
			return fail(EAGAIN);
		}
	}

	s2cLog.debug() << *this << ": Going to perform S2C call" << s2cLog.endLog;

	{
		std::unique_lock lock(_rwlock);
		if (!_activeCall) {
			usingInterrupt = true;
		} else if (currentThread().get() != this) {
			// we have an active call, so the client is waiting for a reply and is able to perform an S2C call,
			// but we're not the active thread. thus, in order to guarantee the client doesn't receive a reply
			// and stop waiting before we get a chance to perform our S2C call, let's make sure replies are deferred.
			_deferReplyForS2C = true;
			deferringReply = true;
		}
	}

	if (usingInterrupt) {
		// signal the thread that we want to perform an S2C call and wait for it to give us the green light
		s2cLog.debug() << *this << ": Sending S2C signal" << s2cLog.endLog;
		try {
			sendSignal(LINUX_SIGRTMIN + 1);
		} catch (const std::system_error& e) {
			return fail(e.code().value());
		}
		if (!dtape_semaphore_down_simple(channel->interruptEnter)) {
			const int error = waitError();
			std::unique_lock lock(channel->lock);
			if (channel->interruptEntered) {
				// the green light came just as we gave up; it is ours to take back
				lock.unlock();
				channel->take(channel->interruptEnter);
			} else {
				++channel->interruptsAbandoned;
				lock.unlock();
			}
			return fail(error);
		}
		s2cLog.debug() << *this << ": Got green light to perform S2C call" << s2cLog.endLog;
	}

	{
		std::unique_lock lock(channel->lock);
		channel->replyAwaited = true;
	}
	{
		std::unique_lock lock(_rwlock);
		call.setAddress(_address);
	}

	s2cLog.debug() << *this << ": Going to send S2C message" << s2cLog.endLog;

	// a dropped call is never answered, so the wait below would last for ever
	call.setSendFailureCallback([weakChannel = std::weak_ptr(channel)](int error) {
		auto channel = weakChannel.lock();
		if (!channel) {
			return;
		}
		{
			std::unique_lock lock(channel->lock);
			// the call never reached the client, so nobody has to discard its reply either
			channel->replyOwed = false;
			if (!channel->replyAwaited) {
				return;
			}
			channel->replyAwaited = false;
			channel->sendError = error ? error : EIO;
		}
		dtape_semaphore_up(channel->reply);
	});

	// send the call
	Server::sharedInstance().sendMessage(std::move(call));

	// now let's wait for the reply
	if (!dtape_semaphore_down_simple(channel->reply)) {
		const int error = waitError();
		std::unique_lock lock(channel->lock);
		if (channel->replyAwaited) {
			channel->replyAwaited = false;
			channel->replyOwed = true;
			lock.unlock();
			s2cLog.debug() << *this << ": Abandoning S2C call" << s2cLog.endLog;
			return fail(error);
		}
		// the reply came just as we gave up; use it
		lock.unlock();
		channel->take(channel->reply);
	}

	int sendError = 0;
	{
		std::unique_lock lock(channel->lock);
		sendError = std::exchange(channel->sendError, 0);
	}
	if (sendError) {
		s2cLog.debug() << *this << ": S2C call could not be sent (" << sendError << ")" << s2cLog.endLog;
		return fail(sendError);
	}

	s2cLog.debug() << *this << ": Received S2C reply" << s2cLog.endLog;

	// extract the reply
	std::optional<Message> reply = std::nullopt;
	{
		std::unique_lock lock(channel->lock);
		reply.swap(channel->received);
	}

	s2cLog.debug() << *this << ": Done performing S2C call" << s2cLog.endLog;
	finish();

	// partially validate the reply. A bad one fails only this call.
	if (!reply || reply->data().size() != expectedReplySize ||
	    reinterpret_cast<const dserver_s2c_replyhdr_t*>(reply->data().data())->s2c_number != expectedReplyNumber) {
		s2cLog.error() << *this << ": Invalid S2C reply" << s2cLog.endLog;
		outErrno = EIO;
		return std::nullopt;
	}

	return reply;
};

uintptr_t DarlingServer::Thread::_mmap(uintptr_t address, size_t length, int protection, int flags, int fd, off_t offset, int& outErrno) {
	// XXX: not sure if we want to force all allocations in 32-bit processes to be in the 32-bit address space.
	//      for now, we leave it up to the caller.
#if 0
	auto process = _process.lock();

	if (!process) {
		throw std::runtime_error("Cannot perform mmap without valid process");
	}

	if (process->architecture() == Process::Architecture::i386 || process->architecture() == Process::Architecture::ARM32) {
		flags |= MAP_32BIT;
	}
#endif

	Message callMessage(sizeof(dserver_s2c_call_mmap_t), (fd < 0) ? 0 : 1);
	auto call = reinterpret_cast<dserver_s2c_call_mmap_t*>(callMessage.data().data());

	call->header.call_number = dserver_callnum_s2c;
	call->header.s2c_number = dserver_s2c_msgnum_mmap;
	call->address = address;
	call->length = length;
	call->protection = protection;
	call->flags = flags;
	call->fd = (fd < 0) ? -1 : 0;
	call->offset = offset;

	if (fd >= 0) {
		auto dupfd = dup(fd);
		if (dupfd < 0) {
			outErrno = errno;
			return (uintptr_t)MAP_FAILED;
		}
		callMessage.pushDescriptor(dupfd);
	}

	s2cLog.debug() << "Performing _mmap with address=" << call->address << ", length=" << call->length << ", protection=" << call->protection << ", flags=" << call->flags << ", fd=" << call->fd << " (" << fd << ")" << ", offset=" << call->offset << s2cLog.endLog;

	auto maybeReplyMessage = _s2cPerform(std::move(callMessage), dserver_s2c_msgnum_mmap, sizeof(dserver_s2c_reply_mmap_t), outErrno);
	if (!maybeReplyMessage) {
		s2cLog.debug() << "_mmap call failed: " << outErrno << s2cLog.endLog;
		return (uintptr_t)MAP_FAILED;
	}

	auto replyMessage = std::move(*maybeReplyMessage);
	auto reply = reinterpret_cast<dserver_s2c_reply_mmap_t*>(replyMessage.data().data());

	s2cLog.debug() << "_mmap returned address=" << reply->address << ", errno_result=" << reply->errno_result << s2cLog.endLog;

	outErrno = reply->errno_result;
	return reply->address;
};

int DarlingServer::Thread::_munmap(uintptr_t address, size_t length, int& outErrno) {
	Message callMessage(sizeof(dserver_s2c_call_munmap_t), 0);
	auto call = reinterpret_cast<dserver_s2c_call_munmap_t*>(callMessage.data().data());

	call->header.call_number = dserver_callnum_s2c;
	call->header.s2c_number = dserver_s2c_msgnum_munmap;
	call->address = address;
	call->length = length;

	s2cLog.debug() << "Performing _munmap with address=" << call->address << ", length=" << call->length << s2cLog.endLog;

	auto maybeReplyMessage = _s2cPerform(std::move(callMessage), dserver_s2c_msgnum_munmap, sizeof(dserver_s2c_reply_munmap_t), outErrno);
	if (!maybeReplyMessage) {
		s2cLog.debug() << "_munmap call failed: " << outErrno << s2cLog.endLog;
		return -1;
	}

	auto replyMessage = std::move(*maybeReplyMessage);
	auto reply = reinterpret_cast<dserver_s2c_reply_munmap_t*>(replyMessage.data().data());

	s2cLog.debug() << "_munmap returned return_value=" << reply->return_value << ", errno_result=" << reply->errno_result << s2cLog.endLog;

	outErrno = reply->errno_result;
	return reply->return_value;
};

int DarlingServer::Thread::_mprotect(uintptr_t address, size_t length, int protection, int& outErrno) {
	Message callMessage(sizeof(dserver_s2c_call_mprotect_t), 0);
	auto call = reinterpret_cast<dserver_s2c_call_mprotect_t*>(callMessage.data().data());

	call->header.call_number = dserver_callnum_s2c;
	call->header.s2c_number = dserver_s2c_msgnum_mprotect;
	call->address = address;
	call->length = length;
	call->protection = protection;

	s2cLog.debug() << "Performing _mprotect with address=" << call->address << ", length=" << call->length << ", protection=" << call->protection << s2cLog.endLog;

	auto maybeReplyMessage = _s2cPerform(std::move(callMessage), dserver_s2c_msgnum_mprotect, sizeof(dserver_s2c_reply_mprotect_t), outErrno);
	if (!maybeReplyMessage) {
		s2cLog.debug() << "_mprotect call failed: " << outErrno << s2cLog.endLog;
		return -1;
	}

	auto replyMessage = std::move(*maybeReplyMessage);
	auto reply = reinterpret_cast<dserver_s2c_reply_mprotect_t*>(replyMessage.data().data());

	s2cLog.debug() << "_mprotect returned return_value=" << reply->return_value << ", errno_result=" << reply->errno_result << s2cLog.endLog;

	outErrno = reply->errno_result;
	return reply->return_value;
};

int DarlingServer::Thread::_msync(uintptr_t address, size_t size, int sync_flags, int& outErrno) {
	Message callMessage(sizeof(dserver_s2c_call_msync_t), 0);
	auto call = reinterpret_cast<dserver_s2c_call_msync_t*>(callMessage.data().data());

	call->header.call_number = dserver_callnum_s2c;
	call->header.s2c_number = dserver_s2c_msgnum_msync;
	call->address = address;
	call->size = size;
	call->sync_flags = sync_flags;

	s2cLog.debug() << "Performing _msync with address=" << call->address << ", size=" << call->size << ", sync_flags=" << call->sync_flags << s2cLog.endLog;

	auto maybeReplyMessage = _s2cPerform(std::move(callMessage), dserver_s2c_msgnum_msync, sizeof(dserver_s2c_reply_msync_t), outErrno);
	if (!maybeReplyMessage) {
		s2cLog.debug() << "_msync call failed: " << outErrno << s2cLog.endLog;
		return -1;
	}

	auto replyMessage = std::move(*maybeReplyMessage);
	auto reply = reinterpret_cast<dserver_s2c_reply_msync_t*>(replyMessage.data().data());

	s2cLog.debug() << "_msync returned return_value=" << reply->return_value << ", errno_result=" << reply->errno_result << s2cLog.endLog;

	outErrno = reply->errno_result;
	return reply->return_value;
};

uintptr_t DarlingServer::Thread::allocatePages(size_t pageCount, int protection, uintptr_t addressHint, bool fixed, bool overwrite) {
	int err = 0;
	int flags = MAP_PRIVATE | MAP_ANONYMOUS;
	if (fixed && overwrite) {
		flags |= MAP_FIXED;
	} else if (fixed) {
		flags |= MAP_FIXED_NOREPLACE;
	}
	auto result = _mmap(addressHint, pageCount * sysconf(_SC_PAGESIZE), protection, flags, -1, 0, err);
	if (result == (uintptr_t)MAP_FAILED) {
		throw std::system_error(err, std::generic_category(), "S2C mmap call failed");
	}
	return result;
};

void DarlingServer::Thread::freePages(uintptr_t address, size_t pageCount) {
	int err = 0;
	if (_munmap(address, pageCount * sysconf(_SC_PAGESIZE), err) < 0) {
		throw std::system_error(err, std::generic_category(), "S2C munmap call failed");
	}
};

uintptr_t DarlingServer::Thread::mapFile(int fd, size_t pageCount, int protection, uintptr_t addressHint, size_t pageOffset, bool fixed, bool overwrite, bool copyOnWrite) {
	int err = 0;
	int flags = copyOnWrite ? MAP_PRIVATE : MAP_SHARED;
	if (fixed && overwrite) {
		flags |= MAP_FIXED;
	} else if (fixed) {
		flags |= MAP_FIXED_NOREPLACE;
	}
	auto result = _mmap(addressHint, pageCount * sysconf(_SC_PAGESIZE), protection, flags, fd, pageOffset * sysconf(_SC_PAGESIZE), err);
	if (result == (uintptr_t)MAP_FAILED) {
		throw std::system_error(err, std::generic_category(), "S2C mmap call failed");
	}
	return result;
};

void DarlingServer::Thread::changeProtection(uintptr_t address, size_t pageCount, int protection) {
	int err = 0;
	if (_mprotect(address, pageCount * sysconf(_SC_PAGESIZE), protection, err) < 0) {
		throw std::system_error(err, std::generic_category(), "S2C mprotect call failed");
	}
};

void DarlingServer::Thread::syncMemory(uintptr_t address, size_t size, int sync_flags) {
	int err = 0;
	if (_msync(address, size, sync_flags, err) < 0) {
		throw std::system_error(err, std::generic_category(), "S2C msync call failed");
	}
};

void DarlingServer::Thread::waitUntilRunning() {
	std::unique_lock lock(_rwlock);
	RunningWaiterGuard guard(_runningWaiters);
	_runningCondvar.wait(lock, [&]() {
		return _running;
	});
};

void DarlingServer::Thread::waitUntilNotRunning() {
	std::unique_lock lock(_rwlock);
	RunningWaiterGuard guard(_runningWaiters);
	_runningCondvar.wait(lock, [&]() {
		return !_running;
	});
};

void DarlingServer::Thread::_deferLocked(bool wait, std::unique_lock<std::mutex>& lock) {
	if (_deferralState == DeferralState::NotDeferred) {
		_deferralState = DeferralState::DeferredNotPending;
	}

	if (wait) {
		RunningWaiterGuard guard(_runningWaiters);
		_runningCondvar.wait(lock, [&]() {
			return !_running;
		});
	}
};

void DarlingServer::Thread::defer(bool wait) {
	std::unique_lock lock(_rwlock);
	_deferLocked(wait, lock);
};

void DarlingServer::Thread::_undeferLocked(std::unique_lock<std::mutex>& lock) {
	DeferralState previousDeferralState;

	previousDeferralState = _deferralState;
	_deferralState = DeferralState::NotDeferred;

	if (previousDeferralState == DeferralState::DeferredPending) {
		Server::sharedInstance().scheduleThread(shared_from_this());
	}
};

void DarlingServer::Thread::undefer() {
	std::unique_lock lock(_rwlock);
	_undeferLocked(lock);
};

uint32_t* DarlingServer::Thread::bsdReturnValuePointer() {
	return &_bsdReturnValue;
};

void DarlingServer::Thread::logToStream(Log::Stream& stream) const {
	stream << "[T:" << _tid << "(" << _nstid << ")]";
};

// These calls require the client to block signals until completion.
// This is the one send-shaped call made under `_rwlock`: it goes to the lane's ring and socket, not through
// `MessageQueue`, so it cannot run a message's failure callback and cannot re-enter this lock.
void DarlingServer::Thread::_publishRingReplyLocked(const std::shared_ptr<RpcRingLane>& lane, Message&& reply) {
	if (!_dead && !_interruptedForSignal && !_deferReplyForS2C && lane == _rpcRingLane) {
		lane->publish(std::move(reply));
	} else {
		lane->shutDown();
	}
};

void DarlingServer::Thread::pushCallReply(std::shared_ptr<Call> expectedCall, Message&& reply) {
	if (expectedCall && _dtapeThread) {
		if (inlineCallActive && dtape_thread_needs_return_cleanup(_dtapeThread)) {
			auto deferredReply = std::make_shared<Message>(std::move(reply));
			setupKernelThread([this, expectedCall, deferredReply] {
				pushCallReply(expectedCall, std::move(*deferredReply));
			});
			return;
		}
		if (!inlineCallActive) {
			dtape_thread_returning_to_user(_dtapeThread);
		}
	}
	std::unique_lock lock(_rwlock);

	if (expectedCall) {
		_deactivateCallLocked(expectedCall);
		if (expectedCall->profile.worker) reply.profileReply(expectedCall->profile.finish(RpcProfile::now()));
	}

	if (expectedCall) {
		if (auto lane = expectedCall->rpcRingReply()) {
			_publishRingReplyLocked(lane, std::move(reply));
			return;
		}
	}

	if (_interruptedForSignal) {
		_recordReply("save-normal", &reply);
		_interrupts.top().savedReplies.push_back(std::move(reply));
	} else if (_deferReplyForS2C) {
		_deferredReply = std::move(reply);
	} else if (!_dead) {
		_recordReply("send", &reply);
		Message toSend = std::move(reply);
		lock.unlock();
		Server::sharedInstance().sendMessage(std::move(toSend));
	}
};

void DarlingServer::Thread::pushCallReplyRaw(std::shared_ptr<Call> expectedCall, const Address& address, const void* data, size_t size) {
	if (expectedCall && _dtapeThread) {
		// Even a host-only query can race thread_abort. Copy its raw reply
		// before leaving the worker stack and finish under thread_lock on a
		// microthread. Never replay an already executed call.
		if (inlineCallActive && dtape_thread_needs_return_cleanup(_dtapeThread)) {
			auto bytes = std::vector<uint8_t>(size);
			if (size) std::memcpy(bytes.data(), data, size);
			setupKernelThread([this, expectedCall, address, bytes = std::move(bytes)] {
				pushCallReplyRaw(expectedCall, address, bytes.data(), bytes.size());
			});
			return;
		}
		if (!inlineCallActive) {
			dtape_thread_returning_to_user(_dtapeThread);
		}
	}
	std::unique_lock lock(_rwlock);

	uint64_t done = 0;
	if (expectedCall) {
		_deactivateCallLocked(expectedCall);
		if (expectedCall->profile.worker) done = expectedCall->profile.finish(RpcProfile::now());

		if (auto lane = expectedCall->rpcRingReply()) {
			Message reply(size, 0);
			if (size > 0 && data != nullptr) {
				std::memcpy(reply.data().data(), data, size);
			}
			_publishRingReplyLocked(lane, std::move(reply));
			return;
		}
	}

	if (_interruptedForSignal) {
		Message reply(size, 0);
		reply.setAddress(address);
		reply.profileReply(done);
		if (size > 0 && data != nullptr) {
			std::memcpy(reply.data().data(), data, size);
		}
		_recordReply("save-normal", &reply);
		_interrupts.top().savedReplies.push_back(std::move(reply));
	} else if (_deferReplyForS2C) {
		Message reply(size, 0);
		reply.setAddress(address);
		reply.profileReply(done);
		if (size > 0 && data != nullptr) {
			std::memcpy(reply.data().data(), data, size);
		}
		_deferredReply = std::move(reply);
	} else if (!_dead) {
		if (SavedReplyCapture::enabled()) {
			Message reply(size, 0);
			reply.setAddress(address);
			if (size > 0 && data != nullptr) {
				std::memcpy(reply.data().data(), data, size);
			}
			_recordReply("send", &reply);
		}
		lock.unlock();
		Server::sharedInstance().sendRawReply(address, data, size, done);
	}
};

DarlingServer::InlineMachMsgState* DarlingServer::Thread::activeInlineMachState() const noexcept {
	if (_impersonating) {
		return nullptr;
	}
	Call* call = (_interruptedForSignal && !_interrupts.empty())
		? _interrupts.top().interruptedCall.get()
		: _activeCall.get();
	return call ? call->inlineMachState() : nullptr;
};

DarlingServer::Thread::RunState DarlingServer::Thread::getRunState() const {
	auto process = this->process();
	if (!process || isDead()) {
		return RunState::Dead;
	}

	char path[64];
	std::snprintf(path, sizeof(path), "/proc/%ld/task/%ld/stat",
		static_cast<long>(process->id()), static_cast<long>(id()));
	int fd = ::open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		return RunState::Dead;
	}
	char buf[1024];
	size_t total = 0;
	while (total < sizeof(buf) - 1) {
		ssize_t n = ::read(fd, buf + total, sizeof(buf) - 1 - total);
		if (n < 0) {
			if (errno == EINTR) continue;
			::close(fd);
			return RunState::Dead;
		}
		if (n == 0) break;
		total += static_cast<size_t>(n);
	}
	::close(fd);
	if (total == 0) {
		return RunState::Dead;
	}
	buf[total] = '\0';

	const char* rparen = std::strrchr(buf, ')');
	if (!rparen || static_cast<size_t>(rparen - buf) + 2 >= total) {
		return RunState::Dead;
	}

	switch (rparen[2]) {
		case 'R':
			return RunState::Running;
		case 'S':
			return RunState::Interruptible;
		case 'D':
			return RunState::Uninterruptible;
		case 'T':
			return RunState::Stopped;
		default:
			return RunState::Dead;
	}
};

bool DarlingServer::Thread::waitWhileUserSuspended(uintptr_t threadStateAddress, uintptr_t floatStateAddress) {
	loadStateFromUser(threadStateAddress, floatStateAddress);
	const bool resumed = dtape_thread_wait_while_user_suspended(_dtapeThread);
	try {
		saveStateToUser(threadStateAddress, floatStateAddress);
	} catch (std::system_error e) {
		// if we fail to save the state back to the process, that likely means the process died or was killed while waiting.
		// it's nothing to worry about. just log it and move on.
		threadLog.warning() << *this << ": failed to save state back to user in waitWhileUserSuspended: " << e.code() << " (" << e.what() << ")" << threadLog.endLog;
	}
	return resumed;
};

void DarlingServer::Thread::sendSignal(int signal) const {
	if (isDead()) {
		return;
	}
	if (_process) {
		if (syscall(SYS_tgkill, _process->id(), id(), signal) < 0) {
			int code = errno;
			throw std::system_error(code, std::generic_category());
		}
	} else {
		throw std::system_error(ESRCH, std::generic_category());
	}
};

void DarlingServer::Thread::jumpToResume(void* stack, size_t stackSize) {
	_resumeContext = _interrupts.top().savedResume;
#if DSERVER_ASAN
	_asanFakeStack = _interrupts.top().savedFakeStack;
	__sanitizer_start_switch_fiber(&_interrupts.top().interruptFakeStack, stack, stackSize);
#endif
#ifdef __x86_64__
	xsim_fiber_jump(&_resumeContext);
#else
	setcontext(&_resumeContext);
#endif
	__builtin_unreachable();
};

dtape_spawn_port_actions_t* DarlingServer::Thread::_takeSpawnPortsLocked() {
	auto* actions = _spawnPorts ? _spawnPorts->actions : nullptr;
	_spawnPorts.reset();
	return actions;
};

void DarlingServer::Thread::notifyDead() {
	bool canRelease = false;
	dtape_spawn_port_actions_t* spawnPorts = nullptr;
	dtape_thread_t* dtapeThread = nullptr;

	{
		std::unique_lock lock(_rwlock);
		if (_dead) {
			return;
		}

		threadLog.debug() << *this << ": thread dying" << threadLog.endLog;
		_dead = true;
		spawnPorts = _takeSpawnPortsLocked();

		if (!_activeCall) {
			// if we have no active call, we won't ever need to run again,
			// so set `_terminating` to make sure that doesn't happen
			_terminating = true;
			canRelease = true;
		}

		dtapeThread = _dtapeThread;
		if (!canRelease) {
			// The worker that runs the active call may now see `_dead`, finish the call and have the duct-taped thread
			// freed while we still use it below. At the latest it does so when dtape_thread_dying() ends its wait.
			dtape_thread_retain(dtapeThread);
		}
	}

	dropRpcRingLane();

	// keep ourselves alive until the duct-taped context is done
	_selfReference = shared_from_this();

	if (spawnPorts) {
		// releasing port rights needs a microthread
		kernelAsync([spawnPorts]() {
			dtape_spawn_port_actions_destroy(spawnPorts);
		});
	}

	dtape_thread_dying(dtapeThread);

	if (canRelease) {
		_scheduleRelease();
	} else {
		resume();
		releaseDuctTapeThreadLater(dtapeThread);
	}

	threadRegistry().unregisterEntry(shared_from_this());
};

dtape_thread_t* DarlingServer::Thread::retainDuctTapeThread() {
	std::unique_lock lock(_rwlock);
	if (_dead || !_dtapeThread) {
		return nullptr;
	}
	dtape_thread_retain(_dtapeThread);
	return _dtapeThread;
};

bool DarlingServer::Thread::fillMachPortChannel(dtape_kqchan_mach_port_t* channel,
		dserver_kqchan_reply_mach_port_read_t* reply, uint64_t buffer, uint64_t bufferSize, bool stackData, bool* hasMoreEvents) {
	std::unique_ptr<dtape_thread_t, decltype(&dtape_thread_release)> requester(
		retainDuctTapeThread(), dtape_thread_release);
	if (!requester) {
		return false;
	}

	auto worker = currentThread();
	struct RestoreMemoryTarget {
		std::shared_ptr<Thread>& target;
		std::shared_ptr<Thread> previous;
		~RestoreMemoryTarget() { target = std::move(previous); }
	} restore{ worker->_channelMemoryTarget,
		std::exchange(worker->_channelMemoryTarget, shared_from_this()) };

	return dtape_kqchan_mach_port_fill(channel, requester.get(), reply, buffer, bufferSize, stackData, hasMoreEvents);
};

bool DarlingServer::Thread::isDead() const {
	std::unique_lock lock(_rwlock);
	return _dead;
};

void DarlingServer::Thread::describeState(std::ostream& out) const {
	// identity fields never change after construction, so they need no lock
	out << "thread tid=" << _tid << " nsid=" << _nstid;
	// a copy, like `process()` returns, so this does not depend on the member's lifetime
	if (auto process = _process) {
		out << " pid=" << process->id();
	}

	// the thread whose lock is held by a stuck microthread is the one this must show, so never wait for it
	std::unique_lock lock(_rwlock, std::try_to_lock);
	if (!lock.owns_lock()) {
		out << ": state unavailable (lock held)";
		return;
	}

	// members are read directly: `activeCall()` and `pendingCall()` take `_rwlock` again, and so does anything richer
	// than `Process::id()` on the process (its own lock may be held by the stuck microthread)
	auto describeCall = [&](const char* name, const std::shared_ptr<Call>& call) {
		if (call) {
			out << " " << name << "=" << Call::callNumberToString(call->number()) << "(" << static_cast<unsigned int>(call->number()) << ")";
		} else {
			out << " " << name << "=none";
		}
	};

	out << ": dead=" << _dead;
	describeCall("activeCall", _activeCall);
	if (_activeCall) {
		out << " activeCallAgeMs=" << (Server::monotonicNs() - _activeCallSinceNs) / 1000000;
	}
	describeCall("pendingCall", _pendingCall);
	out << " deferReplyForS2C=" << _deferReplyForS2C;
	out << " deferredReply=" << _deferredReply.has_value();
	if (std::unique_lock s2cLock(_s2cMutex, std::try_to_lock); !s2cLock.owns_lock()) {
		out << " s2c=unavailable";
	} else if (_s2cChannel) {
		if (std::unique_lock channelLock(_s2cChannel->lock, std::try_to_lock); channelLock.owns_lock()) {
			out << " s2cReplyAwaited=" << _s2cChannel->replyAwaited;
			out << " s2cReplyOwed=" << _s2cChannel->replyOwed;
			out << " s2cReceived=" << _s2cChannel->received.has_value();
			out << " s2cInterruptEntered=" << _s2cChannel->interruptEntered;
			out << " s2cInterruptsAbandoned=" << _s2cChannel->interruptsAbandoned;
		} else {
			out << " s2c=unavailable";
		}
	}
	out << " interruptedForSignal=" << _interruptedForSignal;
	out << " interrupts=" << _interrupts.size();
	if (!_interrupts.empty()) {
		const auto& top = _interrupts.top();
		out << " topSignal=" << top.signal;
		describeCall("interruptedCall", top.interruptedCall);
		if (top.interruptedCall) {
			out << " interruptedCallAgeMs=" << (Server::monotonicNs() - top.interruptedCallSinceNs) / 1000000;
		}
		out << " topSavedReplies=" << top.savedReplies.size();
	}
	out << " pendingSavedReplies=" << _pendingSavedReplies.size();
	out << " addressEmpty=" << _address.isEmpty();
	out << " rpcRingLane=" << !!_rpcRingLane;
};

void DarlingServer::Thread::_dispose() {
	threadLog.debug() << *this << ": dispose thread context" << threadLog.endLog;
	// The last duct-taped thread to go releases us, whether it is the current one or one that exec replaced.
	if (--_dtapeThreadCount == 0) {
		_selfReference = nullptr;
	}
};

void DarlingServer::Thread::_scheduleRelease() {
	// schedule the duct-taped thread to be released
	// dtape_thread_release needs a microthread context, so we call it within a kernel microthread
	threadLog.debug() << *this << ": scheduling release" << threadLog.endLog;
	kernelAsync([self = shared_from_this()]() {
		self->_cancelS2C(true);
		dtape_sync_ipc_thread_dying(self->_dtapeThread);
		std::unique_lock lock(self->_rwlock);
		auto thread = std::exchange(self->_dtapeThread, nullptr);
		lock.unlock();
		dtape_thread_release(thread);
	});
};

void DarlingServer::Thread::_handleInterruptEnterForCurrentThread(bool transparent) {
	{
		std::unique_lock lock(currentThreadVar->_rwlock);

		// replies the client pushed back before this interrupt was entered were sent before anything saved since
		auto& savedReplies = currentThreadVar->_interrupts.top().savedReplies;
		while (!currentThreadVar->_pendingSavedReplies.empty()) {
			currentThreadVar->_recordReply("pending-transfer", &currentThreadVar->_pendingSavedReplies.back());
			savedReplies.push_front(std::move(currentThreadVar->_pendingSavedReplies.back()));
			currentThreadVar->_pendingSavedReplies.pop_back();
		}

		currentThreadVar->_interruptedForSignal = true;

		currentThreadVar->_interrupts.top().continuation = std::move(currentThreadVar->_interruptedContinuation);
	}

	dtape_thread_sigexc_enter(currentThreadVar->_dtapeThread, transparent);

#ifdef __x86_64__
	auto& saveThread = xsimCurrentThreadVar();
	saveThread->_didSyscallReturnDuringInterrupt = false;
	xsim_fiber_save(&saveThread->_syscallReturnHereDuringInterrupt);

	auto& intrThread = xsimCurrentThreadVar();
	if (!intrThread->_didSyscallReturnDuringInterrupt) {
		if (currentThreadVar->_interrupts.top().continuation) {
			currentThreadVar->_interrupts.top().continuation();
		} else if (intrThread->_interrupts.top().interruptedCall) {
			intrThread->_handlingInterruptedCall = true;
			intrThread->_pendingCallOverride = true;
			intrThread->jumpToResume(intrThread->_interrupts.top().savedStack.base, intrThread->_interrupts.top().savedStack.size);
		}
	} else if (intrThread->_handlingInterruptedCall) {
#if DSERVER_ASAN
		const void* dummy;
		size_t dummy2;
		__sanitizer_finish_switch_fiber(currentThreadVar->_interrupts.top().interruptFakeStack, &dummy, &dummy2);
#endif

		intrThread->_handlingInterruptedCall = false;
		intrThread->_pendingCallOverride = false;
	}
#else
	currentThreadVar->_didSyscallReturnDuringInterrupt = false;
	getcontext(&currentThreadVar->_syscallReturnHereDuringInterrupt);

	if (!currentThreadVar->_didSyscallReturnDuringInterrupt) {
		if (currentThreadVar->_interrupts.top().continuation) {
			currentThreadVar->_interrupts.top().continuation();
		} else if (currentThreadVar->_interrupts.top().interruptedCall) {
			currentThreadVar->_handlingInterruptedCall = true;
			currentThreadVar->_pendingCallOverride = true;
			currentThreadVar->jumpToResume(currentThreadVar->_interrupts.top().savedStack.base, currentThreadVar->_interrupts.top().savedStack.size);
		}
	} else if (currentThreadVar->_handlingInterruptedCall) {
#if DSERVER_ASAN
		const void* dummy;
		size_t dummy2;
		__sanitizer_finish_switch_fiber(currentThreadVar->_interrupts.top().interruptFakeStack, &dummy, &dummy2);
#endif

		currentThreadVar->_handlingInterruptedCall = false;
		currentThreadVar->_pendingCallOverride = false;
	}
#endif

	{
		std::unique_lock lock(currentThreadVar->_rwlock);

		if (currentThreadVar->_interrupts.top().savedStack.isValid()) {
			stackPool.free(currentThreadVar->_interrupts.top().savedStack);
		}

		currentThreadVar->_interruptedForSignal = false;
		currentThreadVar->_interrupts.top().interruptedCall = nullptr;
		currentThreadVar->_interrupts.top().continuation = nullptr;
	}

	dtape_thread_sigexc_enter2(currentThreadVar->_dtapeThread);
};

// Called only while this thread's _rwlock is held.
void DarlingServer::Thread::_recordReply(const char* kind, const Message* message, bool force) {
 if (!force && !SavedReplyCapture::enabled()) return;
 SavedReplyCapture::Event e;
 e.kind=kind; e.lifetime=_eid; e.pid=_process->id(); e.darwinPid=_process->nsid();
 e.tid=_tid; e.darwinTid=_nstid; e.depth=_interrupts.size(); e.pending=_pendingInterrupts.size();
 e.active=_activeCall?int(_activeCall->number()):-1;
 e.call=_pendingCall?int(_pendingCall->number()):-1;
 e.interrupted=(!_interrupts.empty() && _interrupts.top().interruptedCall)?int(_interrupts.top().interruptedCall->number()):-1;
 if(message) {
  e.length=message->data().size(); e.descriptors=message->descriptorCount();
  if(e.length>=8) {e.header=true; memcpy(&e.number,message->data().data(),4); memcpy(&e.code,message->data().data()+4,4);}
  auto address=message->address(); e.addressSize=address.rawSize();
  memcpy(e.address.data(),&address.raw(),std::min(e.addressSize,e.address.size()));
 }
 _replyEvents.record(e);
}
void DarlingServer::Thread::_dumpReplyCollision(const Message& incoming) {
 static Log captureLog("saved-reply-capture");
 if (!_interrupts.empty() && !_interrupts.top().savedReplies.empty()) _recordReply("collision-existing", &_interrupts.top().savedReplies.front(), true);
 _recordReply("collision-incoming", &incoming, true);
 if (!_pendingSavedReplies.empty()) _recordReply("collision-pending", &_pendingSavedReplies.front(), true);
 _replyEvents.dump([&](const std::string& line){captureLog.warning()<<line<<captureLog.endLog;});
 SavedReplyCapture::dumpUnowned([&](const std::string& line){captureLog.warning()<<line<<captureLog.endLog;});
 // Resolve address to inode and sender FD only on collision, never on the hot path.
 auto address=incoming.address();
 auto size=address.rawSize();
 std::string path;
 if(size>offsetof(sockaddr_un,sun_path)) {
  auto n=std::min(size- offsetof(sockaddr_un,sun_path),sizeof(address.raw().sun_path));
  path.assign(address.raw().sun_path,n);
  if(!path.empty() && path[0]=='\0')path[0]='@';
  while(!path.empty() && path.back()=='\0')path.pop_back();
 }
 bool found=false;
 std::ifstream unixTable("/proc/"+std::to_string(_process->id())+"/net/unix");
 std::string line;
 while(std::getline(unixTable,line)) {
  std::istringstream row(line);std::string f,inode,socketPath;
  for(int i=0;i<6;++i)row>>f;
  row>>inode;std::getline(row,socketPath);
  auto first=socketPath.find_first_not_of(' ');
  if(first==std::string::npos || socketPath.substr(first)!=path)continue;
  found=true;
  captureLog.warning()<<"sender_socket inode="<<inode<<" path="<<path<<captureLog.endLog;
  std::error_code ec;
  auto directory="/proc/"+std::to_string(_process->id())+"/fd";
  for(auto it=std::filesystem::directory_iterator(directory,ec);!ec && it!=std::filesystem::directory_iterator();it.increment(ec)) {
   auto target=std::filesystem::read_symlink(it->path(),ec);
   if(!ec && target.string()=="socket:["+inode+"]")captureLog.warning()<<"sender_socket fd="<<it->path().filename().string()<<" inode="<<inode<<captureLog.endLog;
   ec.clear();
  }
 }
 if(!found)captureLog.warning()<<"sender_socket unresolved (no matching live /proc socket)"<<captureLog.endLog;
}
