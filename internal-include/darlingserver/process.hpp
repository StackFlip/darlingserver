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

#ifndef _DARLINGSERVER_PROCESS_HPP_
#define _DARLINGSERVER_PROCESS_HPP_

#include <array>
#include <sys/types.h>
#include <exec_witness.hpp>
#include <startup_binding.hpp>
#include <signature_catalog.hpp>
#include <adhoc_codesign.hpp>
#include <springboard_load_validity.hpp>
#include <xsim-credentials.h>
#include <proc_dirty_state.h>
#include <process_signal.hpp>
#include <mutex>
#include <memory>
#include <atomic>
#include <vector>
#include <mutex>
#include <string>
#include <optional>
#include <utility>
#include <shared_mutex>
#include <unordered_map>
#include <unordered_set>

#include <darlingserver/duct-tape.h>
#include <darlingserver/utility.hpp>
#include <darlingserver/kqchan.hpp>
#include <darlingserver/rpc.h>
#include <darlingserver/logging.hpp>
#include <darlingserver/registry.hpp>
#include <darlingserver/rpc-supplement.h>

struct DTapeHooks;

namespace DarlingServer {
	class Thread;

	namespace CodeSigning {
		struct Image;
	};
	class Server;
	class Call;

	class Process: public Loggable, public std::enable_shared_from_this<Process> {
		friend class Thread;
		friend class Server;
		friend class Call; // HACK; see Call.cpp
		friend class Kqchan;
		friend class Registry<Process>;

	public:
		struct SpawnExecOptions {
			std::optional<bool> datalessPolicy;
			dtape_spawn_port_actions_t* portActions = nullptr;
			// The launch requirement the new image must satisfy; see CodeSigning::checkLaunchRequirement.
			std::vector<uint8_t> launchRequirement;
		};

		enum class Architecture {
			Invalid = dserver_rpc_architecture_invalid,
			i386 = dserver_rpc_architecture_i386,
			x86_64 = dserver_rpc_architecture_x86_64,
			ARM32 = dserver_rpc_architecture_arm32,
			ARM64 = dserver_rpc_architecture_arm64,
		};

		static constexpr const char* architectureToString(Architecture architecture) {
			switch (architecture) {
				case Architecture::i386:    return "i386";
				case Architecture::x86_64:  return "x86_64";
				case Architecture::ARM32:   return "ARM32";
				case Architecture::ARM64:   return "ARM64";
				default: return "Unknown";
			}
		}

		struct MemoryInfo {
			uint64_t virtualSize;
			uint64_t residentSize;
			uint64_t residentPeak;
			/** Resident memory without a file behind it, private or shared. */
			uint64_t internalSize;
			/** Resident memory read from files. */
			uint64_t externalSize;
			/** Memory without a file behind it that was moved to swap. */
			uint64_t swappedSize;
			uint64_t pageSize;
			uint64_t regionCount;
		};

		struct MemoryRegionInfo {
			uintptr_t startAddress = 0;
			uint64_t pageCount = 0;
			int protection = 0;
			uint64_t mapOffset = 0;
			bool shared = false;
			uint32_t devMajor = 0;
			uint32_t devMinor = 0;
			uint64_t inode = 0;
		};

		struct RegisteredBackingKey {
			uint32_t devMajor = 0;
			uint32_t devMinor = 0;
			uint64_t inode = 0;

			bool operator==(const RegisteredBackingKey& other) const noexcept {
				return devMajor == other.devMajor && devMinor == other.devMinor && inode == other.inode;
			}
		};

		struct RegisteredBackingKeyHash {
			size_t operator()(const RegisteredBackingKey& key) const noexcept {
				uint64_t h = key.inode;
				h ^= (static_cast<uint64_t>(key.devMajor) << 32) ^ static_cast<uint64_t>(key.devMinor);
				h *= 0x9e3779b97f4a7c15ULL;
				return static_cast<size_t>(h ^ (h >> 32));
			}
		};

		struct RegisteredBackingEntry {
			std::shared_ptr<FD> fd;
			bool writable = false;
		};

		struct NamedMappingEntry {
			uint64_t address = 0;
			uint64_t size = 0;
			int maximum = 0;
		};

		struct CachedExecUuid {
			bool valid = false;
			uint64_t header = 0;
			uint32_t devMajor = 0;
			uint32_t devMinor = 0;
			uint64_t inode = 0;
			uint8_t uuid[16]{};
		};

	private:
		pid_t _pid;
		pid_t _nspid;
		EternalID _eid = 0;
		std::shared_ptr<FD> _pidfd;
		FD _procDirectory;
		bool registrationAlive() const;
		mutable std::mutex _procFdLock;
		mutable std::shared_ptr<FD> _mapsFd;
		mutable std::shared_ptr<FD> _linuxPidFd;
		mutable std::mutex _execUuidLock;
		mutable CachedExecUuid _cachedExecUuid;
		mutable std::mutex _backingCacheLock;
		std::unordered_map<RegisteredBackingKey, RegisteredBackingEntry, RegisteredBackingKeyHash> _registeredBackings;
		size_t _registeredBackingsPruneWatermark = 256;
		std::atomic<bool> _backingPruneInFlight{false};
		mutable std::mutex _namedMappingsLock;
		std::vector<NamedMappingEntry> _namedMappings;
		struct CopyArenaSlotKey {
			uint64_t arenaId = 0;
			uint32_t slotIdx = 0;

			bool operator==(const CopyArenaSlotKey& other) const noexcept {
				return arenaId == other.arenaId && slotIdx == other.slotIdx;
			}
		};
		struct CopyArenaSlotKeyHash {
			size_t operator()(const CopyArenaSlotKey& k) const noexcept {
				uint64_t h = k.arenaId ^ (static_cast<uint64_t>(k.slotIdx) * 0x9e3779b97f4a7c15ULL);
				return static_cast<size_t>(h ^ (h >> 32));
			}
		};
		mutable std::mutex _copyArenaHoldsMutex;
		std::unordered_map<CopyArenaSlotKey, uint32_t, CopyArenaSlotKeyHash> _heldCopyArenaSlots;
		bool _copyArenaRetired = false;
		std::mutex _startupCommitLock;
		mutable std::shared_mutex _rwlock;
		std::unordered_map<uint64_t, std::weak_ptr<Thread>> _threads;
		std::string _cachedVchrootPath;
		std::shared_ptr<FD> _vchrootDescriptor;
		mutable std::mutex _taskPublicationLock;
		dtape_task_t* _dtapeTask;
		std::weak_ptr<Process> _parentProcess;
		std::weak_ptr<Process> _responsibleProcess;
		// Only the checked-in fork image can receive a spawn bootstrap action.
		bool _spawnPortsEligible = false;
		bool _startSuspended = false;
		bool _pendingReplacement = false;
        Xsim::StartupBinding _startupBinding;
        uint64_t _startupEpoch = 0;
        bool _productionAppleMain = false;
        mutable Xsim::SignedMainValidity _signedLsdMain;
        mutable Xsim::CatalogBinding _catalogMain;
        mutable Xsim::AdhocBinding _adhocMain;
        mutable Xsim::SignedMainValidity _signedInstalldMain;
        mutable Xsim::SignedMainValidity _signedSpringBoardMain;
        Xsim::StartupIdentity _startupIdentityLocked() const;
        void _openStartupLocked(bool witnessedExec);
        Xsim::ExecWitness _execWitness;
        uint64_t _execTransaction = 0;
        uint64_t _execCount = 0;
        // The exec'ing thread's override, if any, becomes the new image's
        // process credential (xnu kern_fork.c:1047-1053).
        bool _execCredentialSet = false;
        struct xsim_credentials _execCredential{};
        std::shared_ptr<FD> _execListener;
        bool _execFailureSeen = false;
        bool _execDarling = false, _replacementInProgress = false;
        bool _mainCheckinSeen = false, _execCheckinBlocked = false;
        Xsim::ExecWitness::Observation _resolveExecLocked();
        void _markExecReplacement(); // _rwlock held; only after actual old-mm retirement
		bool _sandboxNone = false;
		uint64_t _sandboxGeneration = 0;
		struct SandboxFork { uint64_t parentGeneration=0, childGeneration=0, bornAfter=0, expires=0; bool bound=false; std::weak_ptr<Process> child; };
		std::unordered_map<uint64_t, SandboxFork> _sandboxForks;
		void _initializeSandboxRoot();
		void _publishSandbox();
		bool _stoppedAtStart = false;
		// Process-scoped I/O policy, inherited at fork and kept across exec.
		bool _materializeDatalessFiles = true;
		// Belongs to _execTransaction: applied when that exec's new image checks in, discarded when the exec fails.
		std::optional<SpawnExecOptions> _execSpawnOptions;
		std::vector<uint8_t> _imageLaunchRequirement;
		void _applySpawnExecOptionsLocked();
		dtape_spawn_port_actions_t* _discardSpawnExecOptionsLocked();
		std::unordered_map<uintptr_t, std::shared_ptr<Kqchan>> _kqchannels;
		std::unordered_map<uintptr_t, std::weak_ptr<Kqchan::Process>> _listeningKqchannels;
		dtape_semaphore_t* _dtapeForkWaitSemaphore;
		std::vector<dtape_semaphore_t*> _execWaiters;
		void _wakeExecWaitersLocked();
		void _scheduleWakeExecWaiters();
		Architecture _architecture;
		std::weak_ptr<Process> _tracerProcess;
		std::string _executablePath;
		std::array<uint8_t, 16> _executableUuid = {};
		uint32_t _executablePlatform = 0;
		// The path of the program of _execTransaction, published when the kernel has replaced the image.
		std::string _execPath;
		std::atomic<bool> _dead{false};

		// code signing state; see `dserver_cs_state_t`
		dserver_cs_state_t _csState;
		std::shared_ptr<const CodeSigning::Image> _csImage;
		bool _csMayRegister = false;
		void _resetCodeSigningState();

		std::shared_ptr<Process> _selfReference = nullptr;
		// Duct-taped tasks whose context is this object. Exec adds one while others can still hold the previous one.
		std::atomic<uint32_t> _dtapeTaskCount{1};

  static std::atomic<uint64_t> _watchBirthCounter;
  uint64_t _watchBirthSequence = ++_watchBirthCounter;
  dtape_watchports* _pendingSpawnWatches = nullptr;
  struct WatchTransaction {
   uint64_t bornAfter = 0;
   dtape_watchports* ports = nullptr;
   dtape_task_t* parentTask = nullptr;
   dtape_task_t* childTask = nullptr;
   std::weak_ptr<Process> child;
  };
  std::unordered_map<uint64_t, WatchTransaction> _watchTransactions;
  void _clearWatchTransactions(); // caller holds _rwlock; kernel context required
  void _releaseWatchTransaction(WatchTransaction& transaction);

#if DSERVER_EXTENDED_DEBUG
		std::unordered_map<uint32_t, uintptr_t> _registeredNames;
		std::unordered_map<dtape_port_set_id_t, std::unordered_set<dtape_port_id_t>> _portSetMembers;
#endif

		struct KernelProcessConstructorTag {};

		friend struct ::DTapeHooks;

		bool _readOrWriteMemory(bool isWrite, uintptr_t remoteAddress, void* localBuffer, size_t length, int* errorCode, bool alreadyLocked = false, bool quiet = false) const;

		// execCount numbers a NOTE_EXEC event, see Kqchan::Process::_execsBeforeAttach.
		void _notifyListeningKqchannels(uint32_t event, int64_t data, uint64_t execCount = 0);

#if DSERVER_EXTENDED_DEBUG
		void _registerName(uint32_t name, uintptr_t pointer);
		void _unregisterName(uint32_t name);
		void _addPortSetMember(dtape_port_set_id_t portSetID, dtape_port_id_t portID);
		void _removePortSetMember(dtape_port_set_id_t portSetID, dtape_port_id_t portID);
		void _clearPortSet(dtape_port_set_id_t portSetID);
#endif

		std::shared_ptr<Thread> _pickS2CThread(void) const;

		void _dispose();

		void _setEternalID(EternalID eid);

	public:
		using ID = pid_t;
		using NSID = ID;

		Process(ID id, NSID nsid, Architecture architecture, FD pipe = -1, bool forkChild = false, NSID forkParentNSID = 0);
		Process(KernelProcessConstructorTag tag);
		~Process();

		Process(const Process&) = delete;
		Process& operator=(const Process&) = delete;
		Process(Process&&) = delete;
		Process& operator=(Process&&) = delete;

		/**
		 * The PID of this Process as seen from darlingserver's namespace.
		 */
		ID id() const;

		/**
		 * The PID of this Process as seen from within the container (i.e. launchd's namespace).
		 */
		NSID nsid() const;

		EternalID eternalID() const;

		// A borrowed descriptor for the original process, valid for this Process's lifetime.
		int procDirectory() const;

		std::vector<std::shared_ptr<Thread>> threads() const;

		std::string vchrootPath() const;
		// Prepare before publishing the descriptor/path pair under _rwlock.
		// Preparation failure leaves the previous pair and its ownership intact.
		void setVchrootDirectory(std::shared_ptr<FD> directoryDescriptor);

		std::shared_ptr<Process> parentProcess() const;

		NSID responsibleProcessID() const;
		bool setResponsibleProcess(const std::shared_ptr<Process>& responsible);
		bool maySetProcessResponsibility() const;

		bool startSuspended() const;
		void setStartSuspended(bool startSuspended);
		bool stoppedAtStart() const;
		void setStoppedAtStart(bool stoppedAtStart);
		bool datalessMaterialization() const;
		void setDatalessMaterialization(bool allowed);

		bool readMemory(uintptr_t remoteAddress, void* localBuffer, size_t length, int* errorCode = nullptr) const;
		bool writeMemory(uintptr_t remoteAddress, const void* localBuffer, size_t length, int* errorCode = nullptr) const;

		int notifyCheckin(Architecture architecture, bool mainThread, bool forkChild);
        // On success the process owns options->portActions.
        int prepareExec(bool darling, uint64_t& transaction, std::shared_ptr<FD> listener,
                        const struct xsim_credentials* execCredential, std::string path,
                        std::optional<SpawnExecOptions> options = std::nullopt);
        void execListenerResult(uint64_t transaction);
        // The execve of a checkout will not happen or has failed; `transaction` is the one of its prepareExec().
        void cancelExec(uint64_t transaction);

		void registerKqchan(std::shared_ptr<Kqchan> kqchan);
		void unregisterKqchan(std::shared_ptr<Kqchan> kqchan);

		/**
		 * @param sinceFork The channel follows a tracked child (NOTE_TRACK) and sees every exec since its fork.
		 */
		void registerListeningKqchan(std::shared_ptr<Kqchan::Process> kqchan, bool sinceFork = false);
		void unregisterListeningKqchan(uintptr_t kqchanID);

		bool waitForChildAfterFork();
		dtape_task_t* lookupTask(bool retain, bool waitForExec);

		bool is64Bit() const;
		Architecture architecture() const;

		MemoryInfo memoryInfo() const;
		MemoryRegionInfo memoryRegionInfo(uintptr_t address) const;
		std::shared_ptr<FD> cachedProcMapsFd() const;
		std::shared_ptr<FD> cachedProcMapsFdLocked() const;
		void invalidateProcMapsFd(const std::shared_ptr<FD>& stale) const;
		std::shared_ptr<FD> cachedLinuxPidFd() const;
		bool getCachedExecUuid(CachedExecUuid& out) const;
		void setCachedExecUuid(const CachedExecUuid& in) const;
		void invalidateCachedExecUuid() const;

		int registerBackingFd(uintptr_t address, uint64_t size, int fd);
		void cacheRegisteredBackingFd(uint32_t devMajor, uint32_t devMinor, uint64_t inode, int fd, bool writable);
		bool hasRegisteredBacking(uint32_t devMajor, uint32_t devMinor, uint64_t inode, bool writable) const;
		int lookupRegisteredBackingFd(uint32_t devMajor, uint32_t devMinor, uint64_t inode, bool writable) const;
		void pruneRegisteredBackings();
		void clearRegisteredBackings();

		bool namedMappingOverlap(uint64_t address, uint64_t size) const;
		bool namedMappingHasPartialOverlap(uint64_t start, uint64_t end) const;
		void namedMappingAdd(uint64_t address, uint64_t size, int maximum);
		void namedMappingRemoveCovered(uint64_t start, uint64_t end);
		int namedMappingCheckProtect(uint64_t start, uint64_t size, bool setMaximum, int newProtection) const;
		int untrackNamedMappingVerified(uint64_t address, uint64_t size);
		void clearNamedMappings();
		bool recordCopyArenaHold(uint64_t arenaId, uint32_t slotIdx);
		void releaseCopyArenaHolds(const std::pair<uint64_t, uint32_t>* items, size_t count);
		void releaseAllCopyArenaResources(dtape_task_t* ownerTask, bool retire);
		bool hasPendingReplacement() const;

		std::shared_ptr<Process> tracerProcess() const;
		bool setTracerProcess(std::shared_ptr<Process> tracerProcess);
		/**
		 * Forgets the tracer, but only if it is `tracerProcess`. Returns whether the process has no tracer afterwards.
		 */
		bool clearTracerProcess(std::shared_ptr<Process> tracerProcess);

		/**
		 * The process's (guest) user ID, as the process itself set it.
		 */
		uint32_t guestUID() const;

		/**
		 * The process's code signing state.
		 */
		dserver_cs_state_t codeSigningState() const;

		/**
		 * The image the process registered, if a signed one was.
		 */
		std::shared_ptr<const CodeSigning::Image> codeSigningImage() const;
		bool codeSigningImageForAuditVersion(uint32_t version, std::shared_ptr<const CodeSigning::Image>& image) const;

		/**
		 * Records the image the process starts from.
		 *
		 * @returns `false` if, under the `enforce` policy, the process may not register an image (a
		 *          forked process, or one that already registered since it started).
		 */
		bool registerCodeSigningImage(std::shared_ptr<const CodeSigning::Image> image,
			std::optional<uint64_t> launchGeneration = std::nullopt);
		std::pair<uint64_t, std::vector<uint8_t>> imageLaunchRequirement() const;

		/**
		 * Sets and clears `CS_*` flags; the caller decides which ones may be changed.
		 *
		 * @returns The new flags.
		 */
		uint32_t updateCodeSigningFlags(uint32_t set, uint32_t clear);

		/**
		 * Records that the process called ptrace(PT_DENY_ATTACH).
		 */
		void denyAttach();

		/**
		 * Records that the process applied a sandbox profile. This cannot be undone; the
		 * process's forked children and the images it execs stay marked.
		 */
		void markSandboxed();

		std::string executablePath() const;
		void setExecutablePath(std::string path);
		// The path of the program the process runs now: an execve() that the kernel has completed counts,
		// although the loader of the new program has not checked in yet.
		std::string currentExecutablePath();


		/**
		 * The LC_UUID of the main executable (all zeros when it has none).
		 */
		std::array<uint8_t, 16> executableUuid() const;
		void setExecutableUuid(const std::array<uint8_t, 16>& uuid);
		uint32_t executablePlatform() const;
		void setExecutablePlatform(uint32_t platform);

		uintptr_t allocatePages(size_t pageCount, int protection, uintptr_t addressHint, bool fixed, bool overwrite);
		void freePages(uintptr_t address, size_t pageCount);
		uintptr_t mapFile(int fd, size_t pageCount, int protection, uintptr_t addressHint, size_t pageOffset, bool fixed, bool overwrite);
		void changeProtection(uintptr_t address, size_t pageCount, int protection);
		void syncMemory(uintptr_t address, size_t size, int sync_flags);

		uintptr_t getNextRegion(uintptr_t address) const;

		/**
		 * Informs this Process instance that the process it was managing has died.
		 */
		void notifyDead();
		bool isDead() const;
		uintptr_t knownMainHeader() const;
		bool isSpringBoardProcess() const;
		int credentialSnapshot(struct xsim_credentials* out) const;
        int bindForkCredential(dtape_thread_t* creator,uint32_t child,uint64_t token);
        uint64_t credentialForkBirth() const {return _watchBirthCounter.load();}

		static std::shared_ptr<Process> currentProcess();
		static std::shared_ptr<Process> kernelProcess();
        int platformInfo(uint32_t& value);
        int verifyExtendedId(uint32_t flags, uint64_t extId, bool tryLock = false);
		static int codeSigningStatus(std::shared_ptr<Process> caller, int32_t pid, uint32_t operation,
            uint64_t output, uint64_t usersize, uint64_t audit, bool withAudit);
        static void seedStartupRoot(pid_t pid, const char* loaderPath);
        int commitMainImage(int fd, bool callerMain, uint64_t offset, uint64_t size,
            uintptr_t header, uint64_t& epoch, uint32_t& auditPid, uint32_t& auditVersion);
        static void seedSandboxRoot(pid_t pid);
        static int terminateRegistered(void*, int32_t, const struct xsim_credential_subject*);

		void logToStream(Log::Stream& stream) const;
        static int lifecycleRegistered(void*, int32_t, uint32_t, uint64_t,
            const struct xsim_credential_subject*);
    private:
        std::mutex _dirtyMutex;
        Xsim::SentSignals _sentSignals;
        struct xsim_dirty_state _dirtyState{};

	};
};

#endif // _DARLINGSERVER_PROCESS_HPP_
