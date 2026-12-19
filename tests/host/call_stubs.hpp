// Stand-in types for Call::callFromMessage (included by call_*_test.cpp before the extracted function).
// Message, Process, Thread and the registries record what the real function does to them.
// Descriptor ownership uses the production FD class.
#pragma once
#include <darlingserver/utility.hpp>
#include <darlingserver/registration.hpp>
#include <poll.h>
#include <darlingserver/rpc-profile.hpp>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <atomic>
#include <optional>
#include <ostream>
#include <shared_mutex>
#include <queue>
#include <stack>
#include <stdexcept>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

#define DSERVER_CALL_UNMANAGED_FLAG 0x80000000U
enum : uint32_t {
	dserver_callnum_checkin = 1,
	dserver_callnum_dummy = 2,
	dserver_callnum_sigprocess = 4,
	dserver_callnum_interrupt_enter = 5,
	dserver_callnum_mach_msg_overwrite = 6,
	dserver_callnum_semaphore_wait = 7,
	dserver_callnum_checkout = 8,
	dserver_callnum_main_image_commit = 9,
	dserver_callnum_csops_status = 10,
	dserver_callnum_filesystem_identity = 11,
	dserver_callnum_s2c = 0xdead,
	dserver_callnum_push_reply = 0xbadca11,
	dserver_callnum_dbg = 0x80000003U
};
#define DSERVER_VALID_CALLNUM_CASES case dserver_callnum_checkin: case dserver_callnum_dummy: case dserver_callnum_sigprocess: case dserver_callnum_dbg:
#define DSERVER_CONSTRUCT_CASES CALL_CASE(dummy, DummyCall) CALL_CASE(sigprocess, SigprocessCall) CALL_CASE(dbg, DbgCall)

constexpr uint32_t XSIM_DSERVER_CALLNUM_ADDFILESIGS = 0x5853000AU;
constexpr uint32_t XSIM_DSERVER_CALLNUM_PROC_VERIFY_ID = 0x5853000BU;
constexpr uint32_t XSIM_DSERVER_CALLNUM_REGISTER_BACKING_FD = 0x5853000CU;
constexpr uint32_t XSIM_DSERVER_CALLNUM_UNTRACK_NAMED = 0x5853000DU;
constexpr uint32_t XSIM_DSERVER_CALLNUM_MAP_NAMED = 0x5853000EU;
constexpr uint32_t XSIM_DSERVER_CALLNUM_MAKE_NAMED_COPY = 0x5853000FU;
constexpr uint32_t XSIM_DSERVER_CALLNUM_REGISTER_COPY_ARENA = 0x58530010U;
constexpr uint32_t XSIM_DSERVER_CALLNUM_OPEN_COPY_ARENA = 0x58530011U;
constexpr uint32_t XSIM_DSERVER_CALLNUM_MACH_PORT_DEALLOCATE_BATCH = 0x58530013U;
constexpr uint32_t XSIM_DSERVER_CALLNUM_RELEASE_COPY_SLOTS = 0x58530012U;

typedef struct { uint32_t number; pid_t pid; pid_t tid; uint32_t architecture; } dserver_rpc_callhdr_t;
typedef struct { uint32_t number; int32_t code; } dserver_rpc_replyhdr_t;
typedef struct { dserver_rpc_callhdr_t header; struct { int lifetime_listener_pipe; uint64_t stack_hint; bool is_fork; int parent_pid; } body; } dserver_rpc_call_checkin_t;
typedef struct { dserver_rpc_callhdr_t header; } dserver_rpc_call_dummy_t;
typedef struct { dserver_rpc_callhdr_t header; } dserver_rpc_call_dbg_t;
// the sigprocess call as scripts/generate-rpc-wrappers.py lays it out
typedef struct { dserver_rpc_callhdr_t header; struct {
	int32_t bsd_signal_number, linux_signal_number, sender_pid, code;
	uint64_t signal_address __attribute__((aligned(8)));
	uint64_t thread_state __attribute__((aligned(8)));
	uint64_t float_state __attribute__((aligned(8)));
	uint64_t exception_fault_address __attribute__((aligned(8)));
	uint32_t exception_trapno, exception_err;
	bool has_exception_state;
} body; } dserver_rpc_call_sigprocess_t;
typedef struct { dserver_rpc_callhdr_t header; uint64_t reply; uint64_t reply_size; } dserver_rpc_call_push_reply_t;
typedef struct { dserver_rpc_callhdr_t header; struct { int fd; uint64_t expected_epoch; } body; } dserver_rpc_call_filesystem_identity_t;
typedef struct { dserver_rpc_replyhdr_t header; struct { uint64_t epoch; uint32_t low; uint32_t high; } body; } dserver_rpc_reply_filesystem_identity_t;
typedef struct { dserver_rpc_callhdr_t header; struct { int image; uint64_t offset; uint64_t size; uint64_t header; } body; } dserver_rpc_call_main_image_commit_t;
typedef struct { dserver_rpc_callhdr_t header; struct { pid_t pid; uint32_t operation; uint64_t output; uint64_t usersize; uint64_t audit; bool with_audit; } body; } dserver_rpc_call_csops_status_t;
typedef struct { dserver_rpc_callhdr_t header; struct { uint64_t msg; uint64_t rcv_msg; } body; } dserver_rpc_call_mach_msg_overwrite_t;
typedef struct { dserver_rpc_callhdr_t header; struct { uint32_t wait_name; } body; } dserver_rpc_call_semaphore_wait_t;
typedef struct { dserver_rpc_callhdr_t header; struct { int exec_listener_pipe; } body; } dserver_rpc_call_checkout_t;

using dtape_semaphore_t = void;
static const char* dserver_callnum_to_string(uint32_t) { return "call"; }
static void dtape_semaphore_up(void*) {}
static inline void recordCallStat(uint32_t) {}

struct NullBuf : std::streambuf { int overflow(int c) override { return c; } };
static NullBuf nullBuf;
static std::ostream nullStream(&nullBuf);
namespace DarlingServer {
	struct Log {
		enum class Type { Debug = 1, Info = 2, Warning = 3, Error = 4 };
	};
};
struct LogStub {
	bool enabled(DarlingServer::Log::Type) const { return true; }
	bool isEnabled(DarlingServer::Log::Type) const { return false; }
	std::ostream& debug() const { return nullStream; }
	std::ostream& error() const { return nullStream; }
	static constexpr const char* endLog = "";
};
static LogStub callLog;

namespace DarlingServer {
	using Address = std::string;

	struct Message {
		inline static std::function<void(int)> afterDescriptorExtract;
		std::vector<char> bytes;
		std::vector<int> fds;
		uint64_t receivedAt = 0;
		pid_t kernelPid = -1;
		uid_t kernelUid = getuid();
		Address addr;
		Message() = default;
		Message(size_t size, size_t): bytes(size) {}
		Message(Message&& o): bytes(std::move(o.bytes)), fds(std::move(o.fds)), kernelPid(o.kernelPid), addr(o.addr), kernelUid(o.kernelUid) { o.fds.clear(); }
		Message& operator=(Message&& o) { cleanup(); bytes = std::move(o.bytes); fds = std::move(o.fds); o.fds.clear(); kernelPid = o.kernelPid; kernelUid = o.kernelUid; addr = o.addr; return *this; }
		~Message() { cleanup(); }
		void cleanup() { for (int fd : fds) if (fd != -1) close(fd); fds.clear(); }
		std::vector<char>& data() { return bytes; }
		pid_t pid() const { return kernelPid; }
		uid_t uid() const { return kernelUid; }
		Address address() const { return addr; }
		void setAddress(Address a) { addr = a; }
		std::vector<int> descriptors() const { std::vector<int> r; for (int fd : fds) if (fd != -1) r.push_back(fd); return r; }
		size_t descriptorCount() const { size_t n = 0; for (int fd : fds) if (fd != -1) ++n; return n; }
		int extractDescriptorAtIndex(size_t index) {
			for (size_t i = 0, present = 0; i < fds.size(); ++i) {
				if (fds[i] == -1) continue;
				if (present++ != index) continue;
				int fd = fds[i]; fds[i] = -1;
				if (afterDescriptorExtract) afterDescriptorExtract(fd);
				return fd;
			}
			return -1;
		}
		int extractDescriptorAtSlot(size_t slot) {
			if (slot >= fds.size() || fds[slot] == -1) return -1;
			int fd = fds[slot];
			fds[slot] = -1;
			if (afterDescriptorExtract) afterDescriptorExtract(fd);
			return fd;
		}
		void replaceDescriptors(const std::vector<int>& n) { fds = n; }
	};

	struct Process {
		enum class Architecture { x86_64 };
		pid_t _id, _nsid;
		bool _forkChild;
		pid_t _forkParentNSID;
		FD lifetime;
		inline static std::function<void()> beforeCreate;
		inline static bool failConstruction = false;
		inline static bool constructionFailureObserved = false;
		using NSID = pid_t;
		Process(pid_t id, pid_t nsid, Architecture, FD pipe, bool forkChild = false, pid_t forkParentNSID = 0):
			_id(id), _nsid(nsid), _forkChild(forkChild), _forkParentNSID(forkParentNSID), lifetime(std::move(pipe)) {
			if (beforeCreate) beforeCreate();
			if (failConstruction) {
				constructionFailureObserved = true;
				throw std::system_error(ESRCH, std::generic_category());
			}
		}
		pid_t id() const { return _id; }
		pid_t nsid() const { return _nsid; }
		bool isDead() const { return false; }
		bool readMemory(uint64_t, void*, uint64_t) { return true; }
	};

	struct Call;
	struct Thread {
		struct Interrupt { std::deque<Message> savedReplies; };
		std::shared_ptr<Process> _process; pid_t _nsid; Address address;
		std::shared_mutex _rwlock;
		std::optional<Message> _s2cReply;
		std::deque<Message> _pendingSavedReplies;
		void* _s2cReplySempahore = nullptr;
		bool _s2cCallInFlight = false;
		bool _s2cStaleReplyPending = false;
		bool _s2cStaleReplyUsedInterrupt = false;
		size_t _s2cInterruptAbandoned = 0;
		bool _s2cInterruptEntered = false;
		void* _s2cInterruptEnterSemaphore = nullptr;
		void* _s2cInterruptExitSemaphore = nullptr;
		std::shared_ptr<Call> _pendingCall;
		std::stack<Interrupt> _interrupts;
		std::queue<std::shared_ptr<Call>> _pendingInterrupts;
		Thread(std::shared_ptr<Process> p, pid_t nsid, void*): _process(p), _nsid(nsid) {}
		std::shared_ptr<Process> process() const { return _process; }
		pid_t id() const { return _nsid; }
		pid_t nsid() const { return _nsid; }
		void setAddress(Address a) { address = a; }
		void registerWithProcess() {}
		bool rejectPendingCall = false; // as when a competing call is already pending
		void setPendingCall(std::shared_ptr<Call> c) {
			if (rejectPendingCall) throw std::runtime_error("a call is already pending");
			_pendingCall = c;
		}
		size_t _s2cStaleMappingLength = 0;
		bool _s2cStaleMappingReusable = false;
		void _s2cNoteStaleMapping(const Message&, size_t, bool) {}
		void _recordReply(const char*, const Message* = nullptr, bool = false) {}
		void _dumpReplyCollision(const Message&) {}
		static void kernelAsync(std::function<void()>) {}
	};
	inline std::ostream& operator<<(std::ostream& o, const Thread&) { return o; }

	template<class T> struct Registry {
		std::map<pid_t, std::shared_ptr<T>> m;
		std::shared_ptr<T> registerIfAbsent(pid_t id, std::function<std::shared_ptr<T>()> make) {
			if (m.count(id)) return m[id];
			auto t = make();
			if (t) m[id] = t;
			return t;
		}
		std::optional<std::shared_ptr<T>> lookupEntryByID(pid_t id) const {
			for (const auto& kv : m) {
				if (kv.second && kv.second->id() == id) return kv.second;
			}
			return std::nullopt;
		}
		std::optional<std::shared_ptr<T>> lookupEntryByNSID(pid_t nsid) const {
			auto it = m.find(nsid);
			if (it != m.end() && it->second) return it->second;
			return std::nullopt;
		}
	};
	static Registry<Process> procs;
	static Registry<Thread> threads;
	static Registry<Process>& processRegistry() { return procs; }
	static Registry<Thread>& threadRegistry() { return threads; }

	struct Server {
		inline static bool failMonitoring = false;
		inline static bool monitoringFailureObserved = false;
		static Server& sharedInstance() { static Server s; return s; }
		void monitorProcess(std::shared_ptr<Process>) {
			if (failMonitoring) {
				monitoringFailureObserved = true;
				throw std::runtime_error("injected monitor registration failure");
			}
		}
		inline static uint32_t rawReplyNumber = 0;
		inline static int32_t rawReplyCode = 0;
		inline static int rawReplyCount = 0;
		void sendRawReply(const Address&, const void* data, size_t size) {
			++rawReplyCount;
			if (size == sizeof(dserver_rpc_replyhdr_t) && data) {
				dserver_rpc_replyhdr_t reply{};
				std::memcpy(&reply, data, sizeof(reply));
				rawReplyNumber = reply.number;
				rawReplyCode = reply.code;
			}
		}
	};

	struct InlineMachMsgState {
		static constexpr uint32_t kMagic = 0x584d494eU;
		static constexpr size_t kMaxBytes = 4096;
		bool active = false;
		size_t recvWrittenEnd = 0;
		bool sendValid = false;
		uintptr_t sendBase = 0;
		size_t sendLen = 0;
		unsigned char sendBuf[kMaxBytes]{};
		bool recvActive = false;
		uintptr_t recvBase = 0;
		size_t recvCap = 0;
	};
	struct XsimMachInlineReqMeta {
		uint32_t magic;
		uint16_t send_inline_len;
		uint16_t recv_inline_cap;
	};

	struct Call {
		RpcProfile profile;
		enum class Number { InterruptEnter, Other };
		virtual ~Call() = default;
		virtual Number number() const { return Number::Other; }
		void processCall() {}
		// the reply sent to a call refused before it entered a thread slot
		inline static bool armingRefused = false;
		inline static int basicReply = 0;
		bool _transparentInterrupt = false;
		std::shared_ptr<Process> _filesystemCaller;
		bool _filesystemShape = false;
		std::shared_ptr<Process> _authenticatedProcess;
		bool _requestShapeValid = false;
		bool _descriptorShapeValid = false;
		uint32_t _semaphoreWaitName = 0;
		bool _nonExecCheckout = false;
		static void recordInlineMachEligible() {}
		void markArmingRefused() { armingRefused = true; }
		void sendBasicReply(int code) { basicReply = code; }
		struct MachMsgOverwrite;
		static std::shared_ptr<Call> callFromMessage(Message&&, ProcessRegistrations&, bool replay = false);
		static std::shared_ptr<Call> callFromMessage(Message&& message) {
			ProcessRegistrations pending;
			auto result = callFromMessage(std::move(message), pending);
			if (!pending.empty()) {
				pollfd event{pending.fd(), POLLIN, 0};
				if (poll(&event, 1, 3000) != 1) throw std::runtime_error("registration timeout");
				auto job = pending.complete();
				if (job->error) std::rethrow_exception(job->error);
				Server::sharedInstance().monitorProcess(job->process);
				procs.m[job->process->nsid()] = job->process;
				return callFromMessage(std::move(job->first), pending, true);
			}
			return result;
		}
	};
	struct Call::MachMsgOverwrite : Call {
		InlineMachMsgState st{};
		InlineMachMsgState& mutableInlineMachState() { return st; }
	};
	struct DbgCall : Call {
		DbgCall(std::shared_ptr<Thread>, dserver_rpc_call_dbg_t*, Message&&) {}
	};
	struct DummyCall : Call {
		DummyCall(std::shared_ptr<Thread>, dserver_rpc_call_dummy_t*, Message&&) {}
	};
	struct SigprocessCall : Call {
		dserver_rpc_call_sigprocess_t call;
		SigprocessCall(std::shared_ptr<Thread>, dserver_rpc_call_sigprocess_t* c, Message&&): call(*c) {}
	};
}

static inline void handleAddFileSigsCall(DarlingServer::Message&&) {}
static inline void handleProcVerifyIdCall(DarlingServer::Message&&) {}
static inline void handleRegisterBackingFdCall(DarlingServer::Message&&) {}
static inline void handleUntrackNamedCall(DarlingServer::Message&&) {}
static inline std::shared_ptr<DarlingServer::Call> handleMapNamedCall(DarlingServer::Message&&) { return nullptr; }
static inline std::shared_ptr<DarlingServer::Call> handleMakeNamedCopyCall(DarlingServer::Message&&) { return nullptr; }
static inline std::shared_ptr<DarlingServer::Call> handleRegisterCopyArenaCall(DarlingServer::Message&&) { return nullptr; }
static inline std::shared_ptr<DarlingServer::Call> handleOpenCopyArenaCall(DarlingServer::Message&&) { return nullptr; }
#ifndef CALL_BATCH_INC
static inline std::shared_ptr<DarlingServer::Call> handleMachPortDeallocateBatch(DarlingServer::Message&&) { return nullptr; }
#endif
static inline std::shared_ptr<DarlingServer::Call> handleReleaseCopySlotsCall(DarlingServer::Message&&) { return nullptr; }
static inline int xsimTranslateFilesystemErrno(int e) { return e; }
struct FilesystemRegistryStub {
	int lookup(int, bool, uint64_t, uint64_t&, uint32_t&, uint32_t&) { return 0; }
};
static FilesystemRegistryStub filesystemRegistry;
static inline void sendMainImageCommitReply(const DarlingServer::Address&, int32_t, int32_t, uint64_t, uint64_t, uint64_t) {}
struct MainImageCommitJob {
	std::shared_ptr<DarlingServer::Process> process;
	DarlingServer::Address replyAddr;
	int imageFd = -1;
	bool callerMain = false;
	uint64_t offset = 0, size = 0;
	uintptr_t header = 0;
	pid_t linuxPid = 0, darwinPid = 0;
};
struct CsopsStatusJob {
	std::shared_ptr<DarlingServer::Process> caller;
	std::shared_ptr<DarlingServer::Thread> thread;
	DarlingServer::Address replyAddr;
	bool requestShapeValid = false;
	pid_t headerPid = 0, linuxPid = 0, darwinPid = 0, pid = 0;
	uint32_t operation = 0;
	uint64_t output = 0, usersize = 0, audit = 0;
	bool withAudit = false;
};
template<class J> struct PoolStub { void enqueue(J&&) {} };
static inline PoolStub<MainImageCommitJob>& getMainImageCommitPool() {
	static PoolStub<MainImageCommitJob> p; return p;
}
static inline PoolStub<CsopsStatusJob>& getCsopsStatusPool() {
	static PoolStub<CsopsStatusJob> p; return p;
}
