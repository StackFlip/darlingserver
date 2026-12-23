#include <sandbox_tokens.hpp>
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

#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/call.hpp>
#include <darlingserver/registry.hpp>
#include <darlingserver/exit_status.hpp>
#include <darlingserver/frame-trace.hpp>
#include <darlingserver/code-signing.hpp>
#include <darlingserver/system-config.hpp>
#include <darlingserver/iosurface.hpp>
#include <kern/cs_blobs.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <sys/uio.h>
#include <darlingserver/logging.hpp>

#include <fstream>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <cstdio>
#include <algorithm>
#include <optional>
#include <thread>
#include <vector>
#include <fcntl.h>
#include "../xsim/procmap_query.hpp"
#include "../xsim/region_backing.hpp"

extern "C" int xsim_dserver_mig_stats_enabled(void);
extern "C" uint64_t xsim_dserver_mono_ns(void);
extern "C" void xsim_dserver_record_phase_stat(int32_t kind, uint64_t ns);

#include <sys/mman.h>

extern int xsim_linux_initial_credentials(pid_t, struct xsim_credentials*);

static DarlingServer::Log processLog("process");
std::atomic<uint64_t> DarlingServer::Process::_watchBirthCounter{0};

DarlingServer::Process::Process(ID id, NSID nsid, Architecture architecture, FD pipe, bool forkChild, NSID forkParentNSID):
	_pid(id),
	_nspid(nsid),
	_spawnPortsEligible(forkChild),
	_architecture(architecture)
{
	FD pidfd(pipe ? pipe.extract() : syscall(SYS_pidfd_open, _pid, 0));
	if (!pidfd) {
		throw std::system_error(errno, std::generic_category(), "Failed to open pidfd for process");
	}

	_pidfd = std::make_shared<FD>(std::move(pidfd));
    // _pidfd can be a lifetime pipe. This separately owns a real Linux pidfd.
    if (int error = _execWitness.initialize(id))
        throw std::system_error(error, std::generic_category(), "Cannot retain actual process lifetime");
	_procDirectory = FD(open(("/proc/" + std::to_string(id)).c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));

	// we could use stat instead of status, but it's more complicated with comm potentially getting in the way of parsing (it can include whitespace and parentheses)
	std::ifstream statusFile("/proc/" + std::to_string(id) + "/status");
	std::string line;

	std::shared_ptr<Process> parentProcess = nullptr;

	while (std::getline(statusFile, line)) {
		if (line.substr(0, sizeof("PPid") - 1) == "PPid") {
			auto pos = line.find_last_of('\t');
			std::string id;

			if (pos != line.npos) {
				id = line.substr(pos + 1);
			}

			if (id.empty()) {
				throw std::runtime_error("Failed to parse parent process ID");
			}

			if (auto maybeParentProcess = processRegistry().lookupEntryByID(std::stoi(id))) {
				parentProcess = *maybeParentProcess;
				_parentProcess = parentProcess;
			}

			break;
		}
	}

	// Parent death and exec can now run concurrently with construction.
	// Keep the authenticated parent's task stable through inheritance.
	std::shared_lock<std::shared_mutex> parentLock;
	if (parentProcess) {
		parentLock = std::shared_lock(parentProcess->_rwlock);
		if (parentProcess->_dead || !parentProcess->_dtapeTask) {
			parentLock.unlock();
			parentProcess.reset();
			_parentProcess.reset();
		} else {
			// A client-supplied parent hint cannot select another task's
			// credentials. Use only the kernel-identified parent on fork.
			if (forkChild && (!forkParentNSID || parentProcess->nsid() == forkParentNSID)) {
				_architecture = parentProcess->_architecture;
				_executablePath = parentProcess->_executablePath;
				_executableUuid = parentProcess->_executableUuid;
				_executablePlatform = parentProcess->_executablePlatform;
			}

			// inherit vchroot from parent process
			_vchrootDescriptor = parentProcess->_vchrootDescriptor;
			_cachedVchrootPath = parentProcess->_cachedVchrootPath;

			_responsibleProcess = parentProcess->_responsibleProcess;
			_materializeDatalessFiles = parentProcess->_materializeDatalessFiles;

			// a forked process runs the same code as its parent, in the same sandbox,
			// but has not denied attachment itself
			_csState = parentProcess->_csState;
			_csState.darling_flags = CodeSigning::darlingFlagsInheritedByFork(_csState.darling_flags);
			_csImage = parentProcess->_csImage;
		}
	}

	if (!parentProcess) {
		_resetCodeSigningState();

		// the first process has no parent to inherit from, so it may register once
		_csMayRegister = (_nspid == 1);
	}

	struct xsim_credentials initialCredentials{};
	if (!parentProcess && xsim_linux_initial_credentials(_pid, &initialCredentials)) {
		throw std::runtime_error("Cannot read initial Linux process credentials");
	}

	// NOTE: see thread.cpp for why it's okay to use `this` here
	_dtapeTask = dtape_task_create(parentProcess ? parentProcess->_dtapeTask : nullptr, _nspid, this, static_cast<dserver_rpc_architecture_t>(_architecture));
	if (parentLock.owns_lock()) parentLock.unlock();
	if (!parentProcess) dtape_task_initialize_credentials(_dtapeTask, &initialCredentials);
	_dtapeForkWaitSemaphore = dtape_semaphore_create(_dtapeTask, 0);
	_initializeSandboxRoot();

	processLog.info() << "New process created with ID " << _pid << " and NSID " << _nspid;
};

bool DarlingServer::Process::registrationAlive() const {
	// The lifetime pipe can close independently of the real process lifetime.
	pollfd lifetime{_pidfd->fd(), POLLIN, 0};
	int events;
	do { events = poll(&lifetime, 1, 0); } while (events < 0 && errno == EINTR);
	return events == 0 && !_execWitness.checkLifetime();
}

DarlingServer::Process::Process(KernelProcessConstructorTag tag):
	_pid(-1),
	_nspid(0)
{
#if __x86_64__
	_architecture = Architecture::x86_64;
#elif __i386__
	_architecture = Architecture::i386;
#elif __aarch64__
	_architecture = Architecture::ARM64;
#elif __arm__
	_architecture = Architecture::ARM32;
#else
	#error Unknown architecture
#endif
	_resetCodeSigningState();
	_dtapeTask = dtape_task_create(nullptr, _nspid, this, static_cast<dserver_rpc_architecture_t>(_architecture));
};

DarlingServer::Process::~Process() {
	clearRegisteredBackings();
	clearNamedMappings();
	releaseAllCopyArenaResources(nullptr, true);
	{
		std::lock_guard<std::mutex> fdLock(_procFdLock);
		_mapsFd.reset();
		_linuxPidFd.reset();
	}
	invalidateCachedExecUuid();
	processLog.info() << *this << ": process being destroyed" << processLog.endLog;
};

DarlingServer::Process::ID DarlingServer::Process::id() const {
	return _pid;
};

DarlingServer::Process::NSID DarlingServer::Process::nsid() const {
	return _nspid;
};

DarlingServer::EternalID DarlingServer::Process::eternalID() const {
	return _eid;
};

int DarlingServer::Process::procDirectory() const {
	return _procDirectory.fd();
};

void DarlingServer::Process::_setEternalID(EternalID eid) {
	_eid = eid;
};

std::vector<std::shared_ptr<DarlingServer::Thread>> DarlingServer::Process::threads() const {
	std::vector<std::shared_ptr<DarlingServer::Thread>> result;
	std::shared_lock lock(_rwlock);

	for (auto& [nsid, maybeThread]: _threads) {
		if (auto thread = maybeThread.lock()) {
			result.push_back(thread);
		}
	}

	return result;
};

std::string DarlingServer::Process::vchrootPath() const {
	std::shared_lock lock(_rwlock);
	return _cachedVchrootPath;
};

void DarlingServer::Process::setVchrootDirectory(std::shared_ptr<FD> directoryDescriptor) {
	// Prepare the complete candidate before replacing either published field.
	// Keep the temporary buffer owned if readlink or string allocation fails.
	std::unique_ptr<char[]> tmp(new char[4096]);

	auto fdPath = "/proc/self/fd/" + std::to_string(directoryDescriptor->fd());
	auto len = readlink(fdPath.c_str(), tmp.get(), 4095);

	if (len < 0) {
		throw std::system_error(errno, std::generic_category(), "readlink");
	}

	std::string path(tmp.get(), len);
	{
		std::unique_lock lock(_rwlock);
		_vchrootDescriptor.swap(directoryDescriptor);
		_cachedVchrootPath.swap(path);
	}
	// The former descriptor and path are released after unlocking. Readers
	// which retained the old descriptor continue to own that reference.
};

std::shared_ptr<DarlingServer::Process> DarlingServer::Process::currentProcess() {
	auto thread = Thread::currentThread();
	if (!thread) {
		return nullptr;
	}

	return thread->process();
};

std::shared_ptr<DarlingServer::Process> DarlingServer::Process::parentProcess() const {
	return _parentProcess.lock();
};

DarlingServer::Process::NSID DarlingServer::Process::responsibleProcessID() const {
	std::shared_ptr<Process> responsible;
	{
		std::shared_lock lock(_rwlock);
		responsible = _responsibleProcess.lock();
	}
	return responsible && !responsible->isDead() ? responsible->nsid() : nsid();
};

namespace {

std::optional<DarlingServer::Process::ID> kernelParentID(DarlingServer::Process::ID processID) {
	std::ifstream status("/proc/" + std::to_string(processID) + "/status");
	std::string line;
	while (std::getline(status, line)) {
		if (line.compare(0, 5, "PPid:") == 0) {
			std::istringstream parentField(line.substr(5));
			DarlingServer::Process::ID parentID;
			if (parentField >> parentID && parentID > 0) {
				return parentID;
			}
			break;
		}
	}
	return std::nullopt;
}

} // namespace

bool DarlingServer::Process::setResponsibleProcess(const std::shared_ptr<Process>& responsible) {
	if (responsible.get() == this || responsible->isDead() || id() <= 0 ||
		guestUID() != responsible->guestUID()) {
		return false;
	}

	// An entitled service can adopt a child or a service started alongside it by launchd.
	// Use the kernel parent because fork check-in receives a guest-supplied parent PID.
	auto parentID = kernelParentID(id());
	if (!parentID || *parentID != responsible->id()) {
		auto init = processRegistry().lookupEntryByNSID(1);
		if (!init || parentID != (*init)->id() || kernelParentID(responsible->id()) != parentID) {
			return false;
		}
	}

	std::unique_lock lock(_rwlock);
	_responsibleProcess = responsible;
	return true;
};

bool DarlingServer::Process::maySetProcessResponsibility() const {
	std::shared_lock lock(_rwlock);
	return _csImage && _csImage->maySetProcessResponsibility && (_csState.flags & CS_VALID);
};

std::shared_ptr<DarlingServer::Process> DarlingServer::Process::kernelProcess() {
	static std::shared_ptr<Process> process = [&]() {
		auto proc = std::make_shared<Process>(KernelProcessConstructorTag());
		processRegistry().registerEntry(proc, true);
		return proc;
	}();
	return process;
};

bool DarlingServer::Process::startSuspended() const {
	std::shared_lock lock(_rwlock);
	return _startSuspended;
};

void DarlingServer::Process::setStartSuspended(bool startSuspended) {
	std::unique_lock lock(_rwlock);
	_startSuspended = startSuspended;
};

bool DarlingServer::Process::stoppedAtStart() const {
	std::shared_lock lock(_rwlock);
	return _stoppedAtStart;
};

void DarlingServer::Process::setStoppedAtStart(bool stoppedAtStart) {
	std::unique_lock lock(_rwlock);
	_stoppedAtStart = stoppedAtStart;
};

bool DarlingServer::Process::datalessMaterialization() const {
	std::shared_lock lock(_rwlock);
	return _materializeDatalessFiles;
};

void DarlingServer::Process::setDatalessMaterialization(bool allowed) {
	std::unique_lock lock(_rwlock);
	_materializeDatalessFiles = allowed;
};

bool DarlingServer::Process::_readOrWriteMemory(bool isWrite, uintptr_t remoteAddress, void* localBuffer, size_t length, int* errorCode, bool alreadyLocked, bool quiet) const {
	struct iovec local;
	struct iovec remote;
	const auto func = isWrite ? process_vm_writev : process_vm_readv;
	static DarlingServer::Log processMemoryAccessLog("procmem");

	(void)alreadyLocked;
	if (_dead.load()) {
		if (!quiet) processMemoryAccessLog.error()
			<< "Failed to "
			<< (isWrite ? "write " : "read ")
			<< length
			<< " byte(s) at 0x"
			<< std::hex << remoteAddress << std::dec
			<< " in process "
			<< id()
			<< " ("
			<< nsid()
			<< "): process dead"
			<< processMemoryAccessLog.endLog;
		if (errorCode) {
			*errorCode = ESRCH;
		}
		return false;
	}

	if (length == 0) {
		if (errorCode) {
			*errorCode = 0;
		}
		return true;
	}

	local.iov_base = localBuffer;
	local.iov_len = length;

	remote.iov_base = (void*)remoteAddress;
	remote.iov_len = length;

	if (isWrite) {
		bool changed = _catalogMain.invalidate(remoteAddress, length);
		changed |= _adhocMain.invalidate(remoteAddress, length);
		changed |= _signedInstalldMain.invalidate(remoteAddress, length);
		changed |= _signedSpringBoardMain.invalidate(remoteAddress, length);
		if (_signedLsdMain.invalidate(remoteAddress, length)) {
			changed = true;
			processLog.info() << "XSIM_LSD_INVALIDATE pid=" << id() << " reason=server-process-vm-writev address="
				<< remoteAddress << " length=" << length << processLog.endLog;
		}
		if (changed) {
			std::lock_guard lock(_taskPublicationLock);
			dtape_sq_signing_changed(_dtapeTask);
		}
	}

	if (auto curThread = Thread::currentThread();
	    curThread && curThread->process().get() == this) {
		if (auto* st = curThread->activeInlineMachState(); st && st->active && length <= UINTPTR_MAX - remoteAddress) {
			const uintptr_t remoteEnd = remoteAddress + length;
			auto rangesOverlap = [](uintptr_t a0, uintptr_t a1, uintptr_t b0, uintptr_t b1) -> bool {
				return a0 < b1 && b0 < a1;
			};
			auto flushRecvBuf = [&]() {
				if (st->recvWrittenEnd > 0) {
					struct iovec fLocal = { st->recvBuf, st->recvWrittenEnd };
					struct iovec fRemote = { reinterpret_cast<void*>(st->recvBase), st->recvWrittenEnd };
					(void)process_vm_writev(id(), &fLocal, 1, &fRemote, 1, 0);
				}
				st->recvActive = false;
				st->recvWrittenEnd = 0;
				Call::recordInlineMachRecvFlush();
			};
			if (!isWrite) {
				if (st->recvActive && st->recvWrittenEnd > 0) {
					const uintptr_t rStart = st->recvBase;
					const uintptr_t rEnd = st->recvBase + st->recvWrittenEnd;
					if (remoteAddress >= rStart && remoteEnd <= rEnd) {
						std::memcpy(localBuffer, st->recvBuf + (remoteAddress - rStart), length);
						if (errorCode) {
							*errorCode = 0;
						}
						return true;
					}
					if (rangesOverlap(remoteAddress, remoteEnd, rStart, rEnd)) {
						flushRecvBuf();
					}
				}
				if (st->sendValid && remoteAddress >= st->sendBase && remoteEnd <= st->sendBase + st->sendLen) {
					std::memcpy(localBuffer, st->sendBuf + (remoteAddress - st->sendBase), length);
					Call::recordInlineMachSendHit();
					if (errorCode) {
						*errorCode = 0;
					}
					return true;
				}
			} else {
				if (st->sendValid && rangesOverlap(remoteAddress, remoteEnd, st->sendBase, st->sendBase + st->sendLen)) {
					st->sendValid = false;
				}
				if (st->recvActive) {
					if (remoteAddress >= st->recvBase &&
					    remoteAddress - st->recvBase <= st->recvCap &&
					    length <= st->recvCap - (remoteAddress - st->recvBase)) {
						const size_t off = static_cast<size_t>(remoteAddress - st->recvBase);
						if (off <= st->recvWrittenEnd) {
							std::memcpy(st->recvBuf + off, localBuffer, length);
							if (off + length > st->recvWrittenEnd) {
								st->recvWrittenEnd = static_cast<uint16_t>(off + length);
							}
							Call::recordInlineMachRecvHit();
							if (errorCode) {
								*errorCode = 0;
							}
							return true;
						}
						flushRecvBuf();
					} else if (st->recvWrittenEnd > 0 &&
					           rangesOverlap(remoteAddress, remoteEnd, st->recvBase, st->recvBase + st->recvWrittenEnd)) {
						flushRecvBuf();
					}
				}
			}
		}
	}

    const auto transferred = func(id(), &local, 1, &remote, 1, 0);
	if (transferred < 0 || static_cast<size_t>(transferred) != length) {
		// process_vm_readv/writev can stop at a remote page boundary after
		// transferring a positive prefix. The bool contract requires every
		// requested byte; a short copy must not become successful copyout.
		int code = transferred < 0 ? errno : EFAULT;
		if (!quiet) processMemoryAccessLog.error()
			<< "Failed to "
			<< (isWrite ? "write " : "read ")
			<< length
			<< " byte(s) at 0x"
			<< std::hex << remoteAddress << std::dec
			<< " in process "
			<< id()
			<< " ("
			<< nsid()
			<< "): "
			<< code
			<< " ("
			<< strerror(code)
			<< ")"
			<< processMemoryAccessLog.endLog;
		if (errorCode) {
			*errorCode = code;
		}
		return false;
	} else {
		if (processMemoryAccessLog.isEnabled(Log::Type::Debug)) {
			processMemoryAccessLog.debug()
				<< "Successfully "
				<< (isWrite ? "wrote " : "read ")
				<< length
				<< " byte(s) at 0x"
				<< std::hex << remoteAddress << std::dec
				<< " in process "
				<< id()
				<< " ("
				<< nsid()
				<< ")"
				<< processMemoryAccessLog.endLog;
		}
		if (errorCode) {
			*errorCode = 0;
		}
		return true;
	}
};

bool DarlingServer::Process::readMemory(uintptr_t remoteAddress, void* localBuffer, size_t length, int* errorCode) const {
	return _readOrWriteMemory(false, remoteAddress, localBuffer, length, errorCode);
};

bool DarlingServer::Process::writeMemory(uintptr_t remoteAddress, const void* localBuffer, size_t length, int* errorCode) const {
	// the const_cast is safe; when writing to a process' memory, localBuffer is not modified
	return _readOrWriteMemory(true, remoteAddress, const_cast<void*>(localBuffer), length, errorCode);
};


#include <main_image_join.hpp>
#include <production_apple_policy.hpp>
#include <approved_startup_main.hpp>
#ifdef XSIM_MAIN_VERDICT_HEADER
#include XSIM_MAIN_VERDICT_HEADER
#else
namespace Xsim {
    // Without generated verdicts neither image can match a signed load.
    inline const ApprovedMainVerdict approvedStartupMain{}, approvedArm64StartupMain{}, approvedLsdLoadMain{};
    inline const ApplePlatformProof approvedStartupPlatformProof{}, approvedArm64StartupPlatformProof{};
}
#endif
#ifndef XSIM_STARTUP_LOADER_SHA256
#define XSIM_STARTUP_LOADER_SHA256 ""
#endif
extern "C" int xsim_startup_audit(void*, uint32_t*, uint32_t*);
namespace {
    const Xsim::ApprovedStartupMain approvedStartupMains[] = {
        {Xsim::approvedStartupMain, Xsim::approvedStartupPlatformProof},
        {Xsim::approvedArm64StartupMain, Xsim::approvedArm64StartupPlatformProof},
    };
    Xsim::LoaderPin startupLoader;
    std::unique_ptr<Xsim::ExecWitness> startupRoot;
    uint64_t startupRootTransaction = 0;
    pid_t startupRootPid = -1;
    int startupRootError = ENOTSUP;
    std::mutex startupRootMutex;
}
void DarlingServer::Process::seedStartupRoot(pid_t pid, const char* loaderPath) {
    auto root = std::make_unique<Xsim::ExecWitness>();
    int error = startupLoader.initialize(loaderPath, XSIM_STARTUP_LOADER_SHA256);
    if (!error) error = root->initialize(pid);
    if (!error) error = root->prepare(reinterpret_cast<uintptr_t>(&Process::seedStartupRoot), startupRootTransaction);
    startupRootPid = pid; startupRootError = error;
    if (!error) startupRoot = std::move(root);
}
Xsim::StartupIdentity DarlingServer::Process::_startupIdentityLocked() const {
    uint32_t pid = 0, version = 0;
    if (!_dtapeTask || xsim_startup_audit(_dtapeTask, &pid, &version)) return {};
    return {static_cast<uint64_t>(_eid), _startupEpoch, reinterpret_cast<uintptr_t>(_dtapeTask), pid, version};
}
void DarlingServer::Process::_openStartupLocked(bool witnessedExec) {
    bool witnessedRoot = false;
    {
        std::lock_guard rootLock(startupRootMutex);
        if (startupRootPid == _pid) {
            if (startupRoot) {
                auto observation = startupRoot->observe(startupRootTransaction);
                witnessedRoot = observation.state == Xsim::ExecWitness::State::Replaced;
            }
            processLog.info() << "XSIM_STARTUP_ROOT pid=" << _pid << " error=" << startupRootError
                << " replaced=" << witnessedRoot << processLog.endLog;
            startupRoot.reset(); startupRootPid = -1;
        }
    }
    if (!witnessedExec && !witnessedRoot) return;
    _catalogMain.reset(); _adhocMain.reset(); _signedLsdMain.reset(); _signedInstalldMain.reset(); _signedSpringBoardMain.reset(); _startupBinding.reset();
    dtape_sq_signing_changed(_dtapeTask);
    int error = EOVERFLOW;
    if (_startupEpoch != UINT64_MAX) {
        ++_startupEpoch;
        error = _startupBinding.open(_pid, _startupIdentityLocked(), startupLoader);
    }
    auto identity = _startupIdentityLocked();
    processLog.info() << "XSIM_STARTUP_OPEN pid=" << _pid << " nspid=" << _nspid
        << " process=" << _eid << " epoch=" << _startupEpoch << " audit_pid=" << identity.auditPid
        << " audit_version=" << identity.auditVersion << " error=" << error << processLog.endLog;
}
#ifdef XSIM_CATALOG_PUBLISH_ALL
static bool catalogMatchesApproved(
        const Xsim::CatalogRecord* rec,
        const Xsim::ApprovedMainVerdict& approved,
        uint64_t expectedCodeLimit,
        const char* expectedIdentifier,
        const unsigned char (&expectedCdhash)[20]) {
    if (!rec || rec->codeLimit != expectedCodeLimit) return false;
    if (rec->image != approved.imageHash || rec->slice != approved.sliceHash) return false;
    if (rec->fileSize != approved.fileSize || rec->offset != approved.offset || rec->size != approved.size) return false;
    if (rec->identifier != expectedIdentifier || !rec->team.empty()) return false;
    static const char hex[] = "0123456789abcdef";
    if (rec->cdhash.size() != 40) return false;
    for (size_t i = 0; i < 20; ++i) {
        if (rec->cdhash[2 * i] != hex[expectedCdhash[i] >> 4] ||
            rec->cdhash[2 * i + 1] != hex[expectedCdhash[i] & 15]) {
            return false;
        }
    }
    return true;
}
#endif
int DarlingServer::Process::commitMainImage(int fd, bool callerMain, uint64_t offset, uint64_t size,
        uintptr_t header, uint64_t& epoch, uint32_t& auditPid, uint32_t& auditVersion) {
    Xsim::OwnedDescriptor owned(fd);
    epoch = 0; auditPid = 0; auditVersion = 0;
    const bool profilePhases = xsim_dserver_mig_stats_enabled() != 0;
    const uint64_t tPrewarm0 = profilePhases ? xsim_dserver_mono_ns() : 0;
    // Warm SHA-256 and page cache before taking any Process lock so concurrent
    // lookupTask()/readMemory()/verifyExtendedId() calls on tid 19 never stall.
    const auto prewarmedCatalog = Xsim::prewarmCatalogHash(fd, offset, size);
    if (profilePhases) {
        xsim_dserver_record_phase_stat(4, xsim_dserver_mono_ns() - tPrewarm0);
    }
    const uint64_t tCommitLock0 = profilePhases ? xsim_dserver_mono_ns() : 0;
    std::unique_lock<std::mutex> commitGuard(_startupCommitLock);
    std::shared_lock lock(_rwlock);
    struct PublishCommit {
        dtape_task_t* task;
        ~PublishCommit() { dtape_sq_signing_changed(task); }
    } publish{_dtapeTask};
    if (profilePhases) {
        xsim_dserver_record_phase_stat(5, xsim_dserver_mono_ns() - tCommitLock0);
    }
    // A late mandatory commit after untracked same-loader exec cannot retain
    // historical classification. Dropping one's own policy is always safe.
    if (!_startupBinding.pending()) { _productionAppleMain = false; _catalogMain.reset(); _adhocMain.reset(); _signedLsdMain.reset(); _signedInstalldMain.reset(); _signedSpringBoardMain.reset(); _startupBinding.reset(); }
    int error = 0;
    struct stat inputStat{};
    int inputStatError = fd < 0 ? EBADF : fstat(fd, &inputStat) ? errno : 0;
    processLog.info() << "XSIM_MAIN_INPUT pid=" << _pid << " nspid=" << _nspid
        << " offset=" << offset << " size=" << size << " header=" << header
        << " fd_error=" << inputStatError << " fd_device=" << inputStat.st_dev
        << " fd_inode=" << inputStat.st_ino << " fd_size=" << inputStat.st_size << processLog.endLog;
    Xsim::MainImageJoin joined;
    const Xsim::ApprovedStartupMain* approval = nullptr;
    if (_dead) error = ESRCH;
    else if (!callerMain || _replacementInProgress || _execTransaction || !_mainCheckinSeen) error = EPERM;
    if (error) _startupBinding.cancelPending();
    else {
        // consume adopts immediately and owns this FD on every return path.
        owned.value = -1;
        const bool profilePhases = xsim_dserver_mig_stats_enabled() != 0;
        const uint64_t tConsume0 = profilePhases ? xsim_dserver_mono_ns() : 0;
        error = _startupBinding.consume(fd, _startupIdentityLocked(), startupLoader, offset, size, header,
            [&](int actualFD, pid_t actualPID, uint64_t actualOffset, uint64_t actualSize, uintptr_t actualHeader) {
                const uint64_t tCat0 = profilePhases ? xsim_dserver_mono_ns() : 0;
                _catalogMain.bind(actualFD,actualPID,actualOffset,actualSize,actualHeader,_startupIdentityLocked(),&prewarmedCatalog);
                const auto* catalogRec = _catalogMain.current(_startupIdentityLocked(),Xsim::SignatureCatalog::get().generation);
                if (profilePhases) {
                    xsim_dserver_record_phase_stat(1, xsim_dserver_mono_ns() - tCat0);
                }
                bool adhocValid = false;
                if (!catalogRec) {
                    const uint64_t tAd0 = profilePhases ? xsim_dserver_mono_ns() : 0;
                    adhocValid = _adhocMain.bind(actualFD,actualPID,actualOffset,actualSize,actualHeader,_startupIdentityLocked());
                    if (profilePhases) {
                        xsim_dserver_record_phase_stat(2, xsim_dserver_mono_ns() - tAd0);
                    }
                } else {
                    _adhocMain.reset();
                }
                processLog.debug() << "XSIM_CATALOG_BIND pid=" << actualPID << " nspid=" << _nspid
                    << " epoch=" << _startupEpoch << " valid=" << bool(catalogRec)
                    << " adhoc_valid=" << adhocValid << processLog.endLog;
                if (inputStatError == 0) approval = Xsim::approvedStartupMainFor(approvedStartupMains,
                    static_cast<uint64_t>(inputStat.st_size), actualOffset, actualSize);
                if (approval) {
                    const uint64_t tSt0 = profilePhases ? xsim_dserver_mono_ns() : 0;
                    joined = Xsim::inspectMainImage(actualFD, actualPID, actualOffset, actualSize, actualHeader,
                        approval->main,
                        catalogRec ? &catalogRec->image : nullptr,
                        catalogRec ? &catalogRec->slice : nullptr);
                    if (profilePhases) {
                        xsim_dserver_record_phase_stat(3, xsim_dserver_mono_ns() - tSt0);
                    }
                }
#ifdef XSIM_CATALOG_PUBLISH_ALL
                if (catalogRec) {
                    if (catalogMatchesApproved(catalogRec, Xsim::approvedSpringBoardLoadMain, 90368,
                            Xsim::springboardIdentifier, Xsim::springboardCdhash)) {
                        _signedSpringBoardMain.commit({{actualHeader, actualHeader + 90368}});
                        processLog.warning() << "XSIM_SPRINGBOARD_LOAD_VALID pid=" << actualPID << " nspid=" << _nspid
                            << " epoch=" << _startupEpoch << " crypto_error=0 valid=" << _signedSpringBoardMain.valid()
                            << " source=catalog-inproc proof=" << catalogRec->verdict << processLog.endLog;
                    } else if (catalogMatchesApproved(catalogRec, Xsim::approvedInstalldLoadMain, 692480,
                            Xsim::installdIdentifier, Xsim::installdCdhash)) {
                        _signedInstalldMain.commit({{actualHeader, actualHeader + 692480}});
                        processLog.warning() << "XSIM_INSTALLD_LOAD_VALID pid=" << actualPID << " nspid=" << _nspid
                            << " epoch=" << _startupEpoch << " crypto_error=0 valid=" << _signedInstalldMain.valid()
                            << " source=catalog-inproc proof=" << catalogRec->verdict << processLog.endLog;
                    } else if (catalogMatchesApproved(catalogRec, Xsim::approvedLsdLoadMain, 16640,
                            Xsim::lsdIdentifier, Xsim::lsdCdhash)) {
                        _signedLsdMain.commit({{actualHeader, actualHeader + 16640}});
                        processLog.warning() << "XSIM_LSD_LOAD_VALID pid=" << actualPID << " nspid=" << _nspid
                            << " epoch=" << _startupEpoch << " crypto_error=0 valid=" << _signedLsdMain.valid()
                            << " ro_mount=1 source=catalog-inproc proof=" << catalogRec->verdict << processLog.endLog;
                    }
                }
#else
                auto springboard = Xsim::inspectMainImage(actualFD,actualPID,actualOffset,actualSize,actualHeader,Xsim::approvedSpringBoardLoadMain);
                if (!springboard.error && springboard.verdictMatched && springboard.mountReadonly) {
                    char path[4096]{};
                    std::string fdPath="/proc/self/fd/"+std::to_string(actualFD);
                    ssize_t n=readlink(fdPath.c_str(),path,sizeof(path)-1);
                    const char* runtimeRoot=std::getenv("XSIM_LSD_RUNTIME_ROOT");
                    const std::string canonical=runtimeRoot ? std::string(runtimeRoot)+"/System/Library/CoreServices/SpringBoard.app/SpringBoard" : "";
                    int crypto=ENOTSUP; std::string output;
                    if (runtimeRoot && runtimeRoot[0]=='/' && n>0 && std::string(path,n)==canonical)
                        crypto=Xsim::verifySpringBoardLoad(actualFD,actualPID,_startupEpoch,output);
                    if (!crypto) _signedSpringBoardMain.commit({{actualHeader,actualHeader+90368}});
                    processLog.info() << "XSIM_SPRINGBOARD_LOAD_VALID pid=" << actualPID << " nspid=" << _nspid
                        << " epoch=" << _startupEpoch << " crypto_error=" << crypto << " valid=" << _signedSpringBoardMain.valid()
                        << " proof=" << Xsim::approvedSpringBoardLoadMain.verdictHash << " output=" << output << processLog.endLog;
                }
                auto installd = Xsim::inspectMainImage(actualFD,actualPID,actualOffset,actualSize,actualHeader,Xsim::approvedInstalldLoadMain);
                if (!installd.error && installd.verdictMatched && installd.mountReadonly) {
                    char path[4096]{};
                    std::string fdPath="/proc/self/fd/"+std::to_string(actualFD);
                    ssize_t n=readlink(fdPath.c_str(),path,sizeof(path)-1);
                    const char* runtimeRoot=std::getenv("XSIM_LSD_RUNTIME_ROOT");
                    const std::string canonical=runtimeRoot ? std::string(runtimeRoot)+"/usr/libexec/installd" : "";
                    int crypto=ENOTSUP; std::string output;
                    if (runtimeRoot && runtimeRoot[0]=='/' && n>0 && std::string(path,n)==canonical)
                        crypto=Xsim::verifyLsdLoad(actualFD,actualPID,_startupEpoch,output);
                    if (!crypto) _signedInstalldMain.commit({{actualHeader,actualHeader+692480}});
                    processLog.info() << "XSIM_INSTALLD_LOAD_VALID pid=" << actualPID << " nspid=" << _nspid
                        << " epoch=" << _startupEpoch << " crypto_error=" << crypto << " valid=" << _signedInstalldMain.valid()
                        << " proof=" << Xsim::approvedInstalldLoadMain.verdictHash << " output=" << output << processLog.endLog;
                }
                auto lsd = Xsim::inspectMainImage(actualFD,actualPID,actualOffset,actualSize,actualHeader,Xsim::approvedLsdLoadMain);
                if (!lsd.error && lsd.verdictMatched && lsd.mountReadonly) {
                    char path[4096]{};
                    std::string fdPath="/proc/self/fd/"+std::to_string(actualFD);
                    ssize_t n=readlink(fdPath.c_str(),path,sizeof(path)-1);
                    const char* runtimeRoot=std::getenv("XSIM_LSD_RUNTIME_ROOT");
                    const std::string canonical=runtimeRoot ? std::string(runtimeRoot)+"/usr/libexec/lsd" : "";
                    int crypto=ENOTSUP; std::string output;
                    if (runtimeRoot && runtimeRoot[0]=='/' && n>0 && std::string(path,n)==canonical)
                        crypto=Xsim::verifyLsdLoad(actualFD,actualPID,_startupEpoch,output);
                    if (!crypto) {
                        // Frozen lsd's signed interval is [0,16640). The loader
                        // maps TEXT, DATA_CONST and LINKEDIT contiguously here.
                        _signedLsdMain.commit({{actualHeader,actualHeader+16640}});
                    }
                    processLog.info() << "XSIM_LSD_LOAD_VALID pid=" << actualPID << " nspid=" << _nspid
                        << " epoch=" << _startupEpoch << " crypto_error=" << crypto << " valid=" << _signedLsdMain.valid()
                        << " ro_mount=" << lsd.mountReadonly << " segments=" << lsd.segments << " bytes=" << lsd.fileBytes
                        << " proof=" << Xsim::approvedLsdLoadMain.verdictHash << " output=" << output << processLog.endLog;
                }
#endif
            });
        if (profilePhases) {
            xsim_dserver_record_phase_stat(0, xsim_dserver_mono_ns() - tConsume0);
        }
    }
    if (error) { _catalogMain.reset(); _adhocMain.reset(); _signedLsdMain.reset(); _signedInstalldMain.reset(); _signedSpringBoardMain.reset(); }
    uint32_t proposed = 0;
    _productionAppleMain = !error && approval && joined.verdictMatched &&
        Xsim::productionApplePlatformStatus(approval->proof, true, proposed);
    if (!error) {
        auto identity = _startupIdentityLocked();
        epoch = identity.epoch; auditPid = identity.auditPid; auditVersion = identity.auditVersion;
    }
    auto receipt = _startupBinding.receipt();
    processLog.info() << "XSIM_MAIN_RECEIPT pid=" << _pid << " nspid=" << _nspid
        << " process=" << _eid << " epoch=" << epoch << " audit_pid=" << auditPid
        << " audit_version=" << auditVersion << " error=" << error
        << " device=" << receipt.device << " inode=" << receipt.inode << " file_size=" << receipt.fileSize
        << " offset=" << receipt.offset << " size=" << receipt.size << " header=" << receipt.header
        << " bind_stage=" << _startupBinding.stage() << " status_authority=0" << processLog.endLog;
    processLog.info() << "XSIM_MAIN_JOIN pid=" << _pid << " nspid=" << _nspid
        << " process=" << _eid << " epoch=" << epoch << " audit_pid=" << auditPid
        << " audit_version=" << auditVersion << " receipt_error=" << error
        << " join_error=" << joined.error << " segments=" << joined.segments
        << " file_bytes=" << joined.fileBytes << " readonly_mount=" << joined.mountReadonly
        << " backing_guard_proven=" << joined.backingProven
        << " full_image_verdict_match=" << (!error && joined.verdictMatched)
        << " verdict_sha=" << (approval ? approval->main.verdictHash : "")
        << " policy_sha=" << (approval ? approval->main.policyHash : "")
        << " validator_sha=" << (approval ? approval->main.validatorHash : "")
        << " status_authority=0" << processLog.endLog;
    return -error;
}


int DarlingServer::Process::codeSigningStatus(std::shared_ptr<Process> caller, int32_t pid,
        uint32_t operation, uint64_t output, uint64_t usersize, uint64_t audit, bool withAudit) {
    auto perform = [&]() -> int {
    if (processLog.isEnabled(Log::Type::Debug)) {
        processLog.debug() << "XSIM_CSOPS_REQUEST caller=" << (caller ? caller->id() : -1)
            << " target=" << pid << " op=" << operation << " output=" << output << " usersize=" << usersize
            << " audit=" << audit << " with_audit=" << withAudit << processLog.endLog;
    }
    (void)usersize; // XNU STATUS copies exactly four bytes, independent of this size.
#ifdef XSIM_ENTITLEMENT_SIM_SECTION_POLICY
    constexpr bool simSectionPolicy = true;
#else
    constexpr bool simSectionPolicy = false;
#endif
    if (withAudit && !audit) return -22;
    if (!caller) return -3;
    if (operation == Xsim::signingPrepareWritable) {
        if (pid || withAudit) return -22;
        std::shared_lock lock(caller->_rwlock);
        caller->_catalogMain.prepareWritable(caller->id(),output,usersize);
        caller->_adhocMain.prepareWritable(caller->id(),output,usersize);
        caller->_signedInstalldMain.prepareWritable(caller->id(),output,usersize);
        caller->_signedSpringBoardMain.prepareWritable(caller->id(),output,usersize);
        if (caller->_signedLsdMain.prepareWritable(caller->id(),output,usersize))
            processLog.info() << "XSIM_LSD_INVALIDATE pid=" << caller->id() << " reason=prepare-writable address="
                << output << " length=" << usersize << processLog.endLog;
        dtape_sq_signing_changed(caller->_dtapeTask);
        return 0;
    }
    if (operation != 0 && operation != 11 && operation != 14 && operation != 5 && operation != 1 &&
        operation != 7 && operation != 16) return -45;
    if (!pid) pid = caller->nsid();
    if (pid <= 0) return -3;
    auto found = processRegistry().lookupEntryByNSID(pid);
    if (!found) return -3;
    auto target = *found;
    // Catalog publication holds both lifecycle locks via deadlock-safe lock(),
    // and the state lock through copyout. Known retirement cannot race a reply.
    // Acquire shared lifecycle locks when no exec transaction needs resolution
    // and operation != 1 so concurrent commitMainImage/csops_status calls do not serialize.
    auto withPairLifecycleLocks = [&](auto&& body) -> std::optional<int> {
        if (operation != 1) {
            std::shared_lock targetShared(target->_rwlock, std::defer_lock);
            std::shared_lock callerShared(caller->_rwlock, std::defer_lock);
            if (target == caller) {
                targetShared.lock();
            } else {
                std::lock(targetShared, callerShared);
            }
            const bool needExecResolve = (!caller->_dead && caller->_execTransaction) ||
                (target != caller && !target->_dead && target->_execTransaction);
            if (!needExecResolve) {
                return body();
            }
        }
        std::unique_lock targetUnique(target->_rwlock, std::defer_lock);
        std::unique_lock callerUnique(caller->_rwlock, std::defer_lock);
        if (target == caller) {
            targetUnique.lock();
        } else {
            std::lock(targetUnique, callerUnique);
        }
        if (!caller->_dead && caller->_execTransaction) caller->_resolveExecLocked();
        if (target != caller && !target->_dead && target->_execTransaction) target->_resolveExecLocked();
        return body();
    };
    if (const auto res = withPairLifecycleLocks([&]() -> std::optional<int> {
        std::lock_guard signingLock(target->_catalogMain.mutex());
        auto current=target->_startupIdentityLocked();
        if(target->_catalogMain.publish(current) && !target->_signedLsdMain.valid() &&
            !target->_signedInstalldMain.valid() && !target->_signedSpringBoardMain.valid()) {
            if(caller->_dead||target->_dead) return -3;
            auto callerMapsFd = (caller != target) ? caller->cachedProcMapsFdLocked() : nullptr;
            auto targetMapsFd = target->cachedProcMapsFdLocked();
            if(caller->_replacementInProgress||caller->_execTransaction||caller->_pendingReplacement||
                target->_replacementInProgress||target->_execTransaction||target->_pendingReplacement||
                (caller!=target && caller->_startupBinding.validateCurrent(caller->_startupIdentityLocked(),startupLoader,callerMapsFd ? callerMapsFd->fd() : -1))||
                target->_startupBinding.validateCurrent(current,startupLoader,targetMapsFd ? targetMapsFd->fd() : -1)) return -45;
            uint32_t token[8]{};
            if(withAudit) {
                if(!caller->_readOrWriteMemory(false,audit,token,sizeof(token),nullptr,true)) return -14;
                if(token[5]!=current.auditPid||token[7]!=current.auditVersion) return -3;
            }
            auto r=target->_catalogMain.current(current,Xsim::SignatureCatalog::get().generation);
            std::vector<unsigned char> bytes; int result=0;
            const char* entSource = "absent";
            if(operation==1) {
                if(target!=caller)return -45;
                target->_catalogMain.invalidate();
                dtape_sq_signing_changed(target->_dtapeTask);
            }
            else if(operation==11||operation==14) result=Xsim::identityBytes(true,operation==11?r->identifier.c_str():(r->team.empty()?nullptr:r->team.c_str()),usersize,bytes);
            else if(operation==5) {
                if(usersize!=20) result=22;
                else for(size_t i=0;i<40;i+=2)bytes.push_back(std::stoul(r->cdhash.substr(i,2),nullptr,16));
            } else if (operation == 7 || operation == 16) {
                const Xsim::BlobSpan* span = nullptr;
                bool wrapHeader = false;
                Xsim::selectEntitlementSpan(*r, operation, simSectionPolicy, span, wrapHeader, entSource);
                const uint32_t entMagic = (operation == 7) ? 0xfade7171U : 0xfade7172U;
                result = Xsim::entitlementBlobBytes(true, entMagic, span, wrapHeader,
                    Xsim::SignatureCatalog::get().entitlementPack, usersize, bytes);
            } else {
                uint32_t flags = 0x20000001U;
                uint32_t platformFlags = 0;
                if (target->_productionAppleMain &&
                        Xsim::productionApplePlatformStatus(Xsim::approvedStartupPlatformProof, true, platformFlags)) {
                    flags |= platformFlags;
                }
                bytes.resize(4);
                std::memcpy(bytes.data(), &flags, 4);
            }
            if(!bytes.empty() && (output||operation!=0) && !caller->_readOrWriteMemory(true,output,bytes.data(),bytes.size(),nullptr,true)) return -14;
            if (operation == 7 || operation == 16) {
                processLog.debug() << "XSIM_CSOPS_ENTITLEMENTS caller=" << caller->id() << " target=" << target->id()
                    << " audit_pid=" << current.auditPid << " audit_version=" << current.auditVersion
                    << " op=" << operation << " result=" << -result << " bytes=" << bytes.size()
                    << " source=" << entSource << " identity=" << r->identifier << processLog.endLog;
            }
            processLog.debug()<<"XSIM_CATALOG_REPLY caller="<<caller->id()<<" target="<<target->id()
                <<" audit_pid="<<current.auditPid<<" audit_version="<<current.auditVersion<<" op="<<operation
                <<" result="<<-result<<" bytes="<<bytes.size()<<" image="<<r->image<<" identity="<<r->identifier<<processLog.endLog;
            return -result;
        }
        return std::nullopt;
    })) {
        return *res;
    }
    if (const auto res = withPairLifecycleLocks([&]() -> std::optional<int> {
        std::lock_guard adhocLock(target->_adhocMain.mutex());
        auto current=target->_startupIdentityLocked();
        const Xsim::AdhocRecord* adhoc = target->_adhocMain.current(current);
        if(adhoc && !target->_catalogMain.current(current,Xsim::SignatureCatalog::get().generation) &&
            !target->_signedLsdMain.valid() && !target->_signedInstalldMain.valid() &&
            !target->_signedSpringBoardMain.valid()) {
            if(caller->_dead||target->_dead) return -3;
            auto callerMapsFd = (caller != target) ? caller->cachedProcMapsFdLocked() : nullptr;
            auto targetMapsFd = target->cachedProcMapsFdLocked();
            if(caller->_replacementInProgress||caller->_execTransaction||caller->_pendingReplacement||
                target->_replacementInProgress||target->_execTransaction||target->_pendingReplacement||
                (caller!=target && caller->_startupBinding.validateCurrent(caller->_startupIdentityLocked(),startupLoader,callerMapsFd ? callerMapsFd->fd() : -1))||
                target->_startupBinding.validateCurrent(current,startupLoader,targetMapsFd ? targetMapsFd->fd() : -1)) return -45;
            uint32_t token[8]{};
            if(withAudit) {
                if(!caller->_readOrWriteMemory(false,audit,token,sizeof(token),nullptr,true)) return -14;
                if(token[5]!=current.auditPid||token[7]!=current.auditVersion) return -3;
            }
            std::vector<unsigned char> bytes; int result=0;
            const char* entSource = "absent";
            if(operation==1) {
                if(target!=caller) return -45;
                target->_adhocMain.invalidate();
                dtape_sq_signing_changed(target->_dtapeTask);
            } else if(operation==11||operation==14) {
                result=Xsim::identityBytes(true,operation==11?adhoc->identifier.c_str():(adhoc->team.empty()?nullptr:adhoc->team.c_str()),usersize,bytes);
            } else if(operation==5) {
                if(usersize!=20) result=22;
                else bytes.assign(adhoc->cdhash.begin(),adhoc->cdhash.end());
            } else if(operation==7||operation==16) {
                result=adhoc->entitlementBytes(operation,simSectionPolicy,usersize,bytes,entSource);
            } else {
                uint32_t flags = adhoc->statusFlags;
                bytes.resize(4);
                std::memcpy(bytes.data(), &flags, 4);
            }
            if(!bytes.empty() && (output||operation!=0) && !caller->_readOrWriteMemory(true,output,bytes.data(),bytes.size(),nullptr,true)) return -14;
            processLog.debug()<<"XSIM_ADHOC_CSOPS_REPLY caller="<<caller->id()<<" target="<<target->id()
                <<" audit_pid="<<current.auditPid<<" audit_version="<<current.auditVersion<<" op="<<operation
                <<" result="<<-result<<" bytes="<<bytes.size()<<" source="<<entSource<<" identity="<<adhoc->identifier<<processLog.endLog;
            return -result;
        }
        return std::nullopt;
    })) {
        return *res;
    }
    Xsim::StartupIdentity callerIdentity{};
    uint32_t token[8]{};
    {
        std::unique_lock lock(caller->_rwlock);
        if (caller->_dead) return -3;
        if (caller->_execTransaction) caller->_resolveExecLocked();
        callerIdentity = caller->_startupIdentityLocked();
        int currentError = caller->_startupBinding.validateCurrent(callerIdentity, startupLoader);
        if (processLog.isEnabled(Log::Type::Debug)) {
            processLog.debug() << "XSIM_CSOPS_CALLER pid=" << caller->id() << " bound=" << caller->_startupBinding.bound()
                << " current_error=" << currentError << " bind_stage=" << caller->_startupBinding.stage() << processLog.endLog;
        }
        if (caller->_replacementInProgress || caller->_execTransaction || caller->_pendingReplacement || currentError) {
            if (operation == 11) processLog.warning() << "XSIM_CSOPS_BINDING_REFUSAL caller=" << caller->id()
                << " target_nspid=" << pid << " current_error=" << currentError
                << " stage=" << caller->_startupBinding.stage() << " replacement=" << caller->_replacementInProgress
                << " transaction=" << bool(caller->_execTransaction) << " pending=" << bool(caller->_pendingReplacement)
                << processLog.endLog;
            return -45;
        }
        if (withAudit && !caller->_readOrWriteMemory(false, audit, token, sizeof(token), nullptr, true)) return -14;
    }
    uint32_t flags = 0;
    std::vector<unsigned char> identityOutput; int operationError=0;
    const char* entSource = "absent";
    std::string entIdentity;
    Xsim::StartupIdentity targetIdentity{};
    {
        std::unique_lock lock(target->_rwlock);
        if (target->_dead) return -3;
        if (target->_execTransaction) target->_resolveExecLocked();
        targetIdentity = target->_startupIdentityLocked();
        if (!targetIdentity.task) return -3;
        if (withAudit && (token[5] != targetIdentity.auditPid || token[7] != targetIdentity.auditVersion)) return -3;
        if (target->_replacementInProgress || target->_execTransaction || target->_pendingReplacement ||
                target->_startupBinding.validateCurrent(targetIdentity, startupLoader)) return -45;
        if (!(targetIdentity == target->_startupIdentityLocked())) return -45;
        if (operation == 1) {
            if (target != caller) return -45;
            target->_catalogMain.invalidate(); target->_adhocMain.invalidate(); target->_signedLsdMain.invalidate(); target->_signedInstalldMain.invalidate(); target->_signedSpringBoardMain.invalidate();
            dtape_sq_signing_changed(target->_dtapeTask);
            return 0;
        }
        const bool installdValid=target->_signedInstalldMain.valid();
        const bool lsdValid=target->_signedLsdMain.valid();
        const bool springboardValid=target->_signedSpringBoardMain.valid();
        const auto* catalogRecord=target->_catalogMain.current(targetIdentity,Xsim::SignatureCatalog::get().generation);
        const bool catalogPublish=false;
        const bool oldValid=lsdValid || installdValid || springboardValid;
        const bool signedValid=oldValid || catalogPublish;
        std::vector<unsigned char> predicted;
        int shadowError=45;
        if(operation==11 || operation==14) shadowError=Xsim::identityBytes(bool(catalogRecord),catalogRecord ?
            (operation==11 ? catalogRecord->identifier.c_str() : (catalogRecord->team.empty()?nullptr:catalogRecord->team.c_str())):nullptr,usersize,predicted);
        else if(operation==5) shadowError=usersize!=20 ? 22 : catalogRecord ? 0 : 45;
        else if(operation==7 || operation==16) {
            if (catalogRecord) {
                const Xsim::BlobSpan* shadowSpan = nullptr;
                bool shadowWrap = false;
                const char* shadowSource = "absent";
                Xsim::selectEntitlementSpan(*catalogRecord, operation, simSectionPolicy, shadowSpan, shadowWrap, shadowSource);
                const uint32_t entMagic = (operation == 7) ? 0xfade7171U : 0xfade7172U;
                shadowError = Xsim::entitlementBlobBytes(true, entMagic, shadowSpan, shadowWrap,
                    Xsim::SignatureCatalog::get().entitlementPack, usersize, predicted);
            } else {
                shadowError = 45;
            }
        }
        else if(operation==0) shadowError=catalogRecord ? 0 : 45;
        processLog.debug() << "XSIM_CATALOG_SHADOW caller=" << caller->id() << " target=" << target->id()
            << " target_nspid=" << target->nsid() << " audit_pid=" << targetIdentity.auditPid << " audit_version=" << targetIdentity.auditVersion
            << " op=" << operation << " size=" << usersize << " shadow_result=" << -shadowError
            << " catalog_valid=" << bool(catalogRecord) << " publish=" << catalogPublish
            << " image=" << (catalogRecord?catalogRecord->image:"absent") << processLog.endLog;
        if (operation == 11 || operation == 14) {
            // XNU kern_proc.c:3936-3984: IDENTITY and TEAMID share one case.
            // ERANGE under the 8-byte fake header first, then the CS_VALID or
            // CS_DEBUGGED gate at kern_proc.c:3954-3957, then ENOENT for an
            // absent string at kern_proc.c:3966-3969. The scoped load-verified
            // VALID state supplies the gate. The verified CodeDirectory has
            // identifier com.apple.lsd and teamOffset 0, so TEAMID answers
            // ENOENT instead of inventing a team id.
            operationError=Xsim::identityBytes(signedValid,
                catalogPublish ? (operation==11 ? catalogRecord->identifier.c_str() : (catalogRecord->team.empty()?nullptr:catalogRecord->team.c_str())) :
                springboardValid ? (operation == 11 ? Xsim::springboardIdentifier : nullptr) :
                installdValid ? (operation == 11 ? Xsim::installdIdentifier : nullptr) :
                (lsdValid ? (operation == 11 ? Xsim::lsdIdentifier : Xsim::lsdTeamId) : nullptr),
                usersize,identityOutput);
            if (operationError && identityOutput.empty()) {
                processLog.warning() << "XSIM_CSOPS_IDENTITY_REFUSAL caller=" << caller->id()
                    << " target=" << target->id() << " target_nspid=" << target->nsid()
                    << " audit_pid=" << targetIdentity.auditPid << " audit_version=" << targetIdentity.auditVersion
                    << " op=" << operation << " usersize=" << usersize << " with_audit=" << withAudit
                    << " lsd_valid=" << lsdValid << " installd_valid=" << installdValid
                    << " springboard_valid=" << springboardValid << " result=" << -operationError << processLog.endLog;
                return -operationError;
            }
        } else if (operation == 7 || operation == 16) {
            if (!catalogRecord) return -45;
            if (!signedValid) return -22;
            const Xsim::BlobSpan* span = nullptr;
            bool wrapHeader = false;
            Xsim::selectEntitlementSpan(*catalogRecord, operation, simSectionPolicy, span, wrapHeader, entSource);
            const uint32_t entMagic = (operation == 7) ? 0xfade7171U : 0xfade7172U;
            operationError = Xsim::entitlementBlobBytes(true, entMagic, span, wrapHeader,
                Xsim::SignatureCatalog::get().entitlementPack, usersize, identityOutput);
            entIdentity = catalogRecord->identifier;
            if (operationError && identityOutput.empty()) return -operationError;
        } else if (operation == 5) {
            // XNU kern_proc.c:3706-3722: CS_OPS_CDHASH needs an exact
            // CS_CDHASH_LEN (20) byte buffer, else EINVAL. Only the scoped
            // verified mapping backs real cdhash bytes; any other target keeps
            // the truthful unsupported answer instead of a fabricated hash.
            if(catalogPublish) {
                operationError=usersize==20 ? 0 : 22;
                if(!operationError) for(size_t i=0;i<40;i+=2) identityOutput.push_back(std::stoul(catalogRecord->cdhash.substr(i,2),nullptr,16));
            } else operationError=springboardValid ? Xsim::springboardCdhashBytes(true,usersize,identityOutput) :
                installdValid ? Xsim::installdCdhashBytes(true,usersize,identityOutput) :
                Xsim::cdhashBytes(lsdValid,usersize,identityOutput);
            if (operationError) return -operationError;
        } else if (signedValid) {
            flags = 0x20000001U; // Actual signed and load-valid, no new PLATFORM claim.
            uint32_t platformFlags = 0;
            if (target->_productionAppleMain &&
                    Xsim::productionApplePlatformStatus(Xsim::approvedStartupPlatformProof, true, platformFlags)) {
                flags |= platformFlags;
            }
        } else if (!target->_productionAppleMain ||
                !Xsim::productionApplePlatformStatus(Xsim::approvedStartupPlatformProof,true,flags)) return -45;
    }
    {
        // Never hold caller and target locks together. This avoids symmetric
        // cross-task query deadlocks. The target state above is the snapshot.
        std::unique_lock lock(caller->_rwlock);
        if (caller->_dead) return -3;
        if (!(callerIdentity == caller->_startupIdentityLocked()) || caller->_replacementInProgress ||
                caller->_execTransaction || caller->_pendingReplacement ||
                caller->_startupBinding.validateCurrent(callerIdentity, startupLoader)) return -45;
        if (operation == 11 || operation == 14) {
            if (!caller->_readOrWriteMemory(true,output,identityOutput.data(),identityOutput.size(),nullptr,true)) return -14;
        } else if (operation == 7 || operation == 16) {
            if (!caller->_readOrWriteMemory(true,output,identityOutput.data(),identityOutput.size(),nullptr,true)) return -14;
        } else if (operation == 5) {
            if (!caller->_readOrWriteMemory(true,output,identityOutput.data(),identityOutput.size(),nullptr,true)) return -14;
        } else if (output && !caller->_readOrWriteMemory(true, output, &flags, sizeof(flags), nullptr, true)) return -14;
    }
    if (operation == 11 || operation == 14) {
        processLog.info() << "XSIM_CSOPS_IDENTITY caller=" << caller->id() << " target=" << target->id()
            << " target_nspid=" << target->nsid() << " audit_pid=" << targetIdentity.auditPid
            << " audit_version=" << targetIdentity.auditVersion << " op=" << operation
            << " bytes=" << identityOutput.size() << " result=" << -operationError
            << " identity=" << (identityOutput.size() > 8 ?
                std::string(reinterpret_cast<const char*>(identityOutput.data()+8)) : std::string("absent"))
            << processLog.endLog;
        return -operationError;
    }
    if (operation == 7 || operation == 16) {
        processLog.debug() << "XSIM_CSOPS_ENTITLEMENTS caller=" << caller->id() << " target=" << target->id()
            << " audit_pid=" << targetIdentity.auditPid << " audit_version=" << targetIdentity.auditVersion
            << " op=" << operation << " result=" << -operationError << " bytes=" << identityOutput.size()
            << " source=" << entSource << " identity=" << entIdentity << processLog.endLog;
        return -operationError;
    }
    if (operation == 5) {
        char cdhashHex[41]{}; for (size_t i=0;i<identityOutput.size()&&i<20;i++)
            snprintf(cdhashHex+2*i,3,"%02x",identityOutput[i]);
        processLog.info() << "XSIM_CSOPS_CDHASH caller=" << caller->id() << " target=" << target->id()
            << " target_nspid=" << target->nsid() << " audit_pid=" << targetIdentity.auditPid
            << " audit_version=" << targetIdentity.auditVersion << " bytes=" << identityOutput.size()
            << " cdhash=" << cdhashHex << " result=" << -operationError << processLog.endLog;
        return -operationError;
    }
    processLog.info() << "XSIM_CSOPS_STATUS caller=" << caller->id() << " caller_nspid=" << caller->nsid()
        << " target=" << target->id() << " target_nspid=" << target->nsid()
        << " process=" << targetIdentity.process << " epoch=" << targetIdentity.epoch
        << " audit_pid=" << targetIdentity.auditPid << " audit_version=" << targetIdentity.auditVersion
        << " flags=" << flags << " with_audit=" << withAudit << " output=" << output
        << " policy=darling-apple-production-platform-v1-or-scoped-lsd-load-v1 revocation=UNKNOWN valid=" << (flags&1) << " enforcement=0 entitlements=0"
        << processLog.endLog;
    return 0;
    };
    const int rawResult = perform();
    if (true)
        processLog.debug() << "XSIM_CSOPS_RAW caller=" << (caller ? caller->id() : -1)
            << " target_nspid=" << pid << " op=" << operation << " usersize=" << usersize
            << " with_audit=" << withAudit << " result=" << rawResult << processLog.endLog;
    return rawResult;
}

int DarlingServer::Process::notifyCheckin(Architecture architecture, bool mainThread, bool forkChild) {
	std::unique_lock lock(_rwlock);
	if (_dead) {
		return -ESRCH;
	}

    // Exact static loader Checkin precedes every next main mapping. Retire
    // historical policy before duplicate dedup, including raw same-loader exec.
    if (mainThread && _mainCheckinSeen) {
        _productionAppleMain = false;
        _catalogMain.reset(); _adhocMain.reset(); _signedLsdMain.reset(); _signedInstalldMain.reset(); _signedSpringBoardMain.reset(); _startupBinding.reset();
        dtape_sq_signing_changed(_dtapeTask);
        clearRegisteredBackings();
        clearNamedMappings();
        std::lock_guard<std::mutex> fdLock(_procFdLock);
        _mapsFd.reset();
    }
    // This resolver runs before either replacement or fork notification. An EOF
    // is only a listener event, and an active old mm never proves target equality.
    if (_replacementInProgress) return -EAGAIN;
    if (_execTransaction) {
        processLog.debug() << *this << ": resolving exec before checkin transaction " << _execTransaction << processLog.endLog;
        auto observed = _resolveExecLocked();
        if (observed.state == Xsim::ExecWitness::State::Unavailable || observed.state == Xsim::ExecWitness::State::Stale)
            return -(observed.error ? observed.error : EAGAIN);
        if (observed.state != Xsim::ExecWitness::State::Replaced && _execTransaction) {
            if (!mainThread) return architecture == _architecture ? 0 : -EINVAL;
            return -EAGAIN;
        }
        if (_execTransaction && !_execDarling) return -ENOTSUP;
    }
    if (_execCheckinBlocked && mainThread && !_pendingReplacement) return -EAGAIN;
    // Ordinary thread registration does not create a process or complete fork.
    // A claimed main-thread header is only a dispatch/dedup hint, never trust.
    if (!mainThread && !_pendingReplacement)
        return architecture == _architecture ? 0 : -EINVAL;
    if (mainThread && _mainCheckinSeen && !_pendingReplacement) return 0;
    bool didExec = _pendingReplacement;
    if (didExec) _replacementInProgress = true;
	dtape_spawn_port_actions_t* oldSpawnPorts = nullptr;

	if (didExec) {
		// exec case

		processLog.info() << *this << ": replacing process with a new task (with architecture \"" << architectureToString(architecture) << "\")" << processLog.endLog;

		// clear all threads except the main thread
		std::shared_ptr<Thread> mainThread = nullptr;
		while (!_threads.empty()) {
			auto it = _threads.begin();
			auto thread = it->second.lock();
            // registerWithProcess can insert/rehash while this lock is dropped.
            // Remove the entry first; never retain an iterator across unlock.
            _threads.erase(it);
			lock.unlock();
			if (thread) {
				if (thread->_nstid == _nspid) {
					mainThread = thread;
				} else {
					thread->_process = nullptr;
					thread->notifyDead();
				}
			}
			lock.lock();
			if (_dead) {
				return -ESRCH;
			}
		}
		if (!mainThread) {
			throw std::runtime_error("Main thread for process died?");
		}
		mainThread->dropRpcRingLane();
		_threads[mainThread->nsid()] = mainThread;

		{
			std::unique_lock threadLock(mainThread->_rwlock);
			oldSpawnPorts = mainThread->_takeSpawnPortsLocked();
		}

		// update the process architecture
		_architecture = architecture;

		_clearWatchTransactions();

		// replace the old task with a new task that inherits from it
		auto oldTask = _dtapeTask;
		++_dtapeTaskCount;
		auto newTask = dtape_task_create(oldTask, _nspid, this, static_cast<dserver_rpc_architecture_t>(_architecture));
		{ std::lock_guard publication(_taskPublicationLock); _dtapeTask = newTask; }
		Thread::refreshCurrentDtapeCache();
		if (_execCredentialSet) dtape_task_exec_credentials(newTask, &_execCredential);
		_execCredentialSet = false;

		// Retire the old signature before exposing the new task identity.
		auto kept = CodeSigning::darlingFlagsKeptAcrossExec(_csState.darling_flags);
		_resetCodeSigningState();
		_csState.darling_flags |= kept;
		_csMayRegister = true;

		// now replace the main thread's duct-taped thread with a new one
		auto oldThread = mainThread->_dtapeThread;
		++mainThread->_dtapeThreadCount;
		auto newThread = dtape_thread_create(_dtapeTask, mainThread->_nstid, mainThread.get());
		{
			// Thread::retainDuctTapeThread() reads it from other threads
			std::unique_lock threadLock(mainThread->_rwlock);
			mainThread->_dtapeThread = newThread;
		}
		Thread::refreshCurrentDtapeCache();
		dtape_watchports_transfer(oldTask, newTask, newThread);
  if (_pendingSpawnWatches) {
   // This is the actual exec replacement main thread. Preparation reserved
   // storage before fork; the remaining valid inactive ports are skipped.
   if (dtape_watchports_attach(newTask, newThread, _pendingSpawnWatches))
    throw std::runtime_error("Cannot install authenticated spawn watchports");
   dtape_watchports_release(_pendingSpawnWatches);
   _pendingSpawnWatches = nullptr;
  }

		// the loader reports the new image's UUID and platform once it has parsed the image
		_executableUuid = {};
		_executablePlatform = 0;

		// S2C calls on the replaced image are never answered
		mainThread->_cancelS2C(false);

		// destroy the fork-wait semaphore
		dtape_semaphore_destroy(_dtapeForkWaitSemaphore);
		_dtapeForkWaitSemaphore = nullptr;

		// release the main thread's old duct-taped thread
		dtape_thread_release(oldThread);

		// release the old task
		releaseAllCopyArenaResources(oldTask, false);
		dtape_task_release(oldTask);

		// create a new fork-wait semaphore for the new task
		_dtapeForkWaitSemaphore = dtape_semaphore_create(_dtapeTask, 0);
	} else if (!forkChild && architecture != _architecture) {
		return -EINVAL;
	}
	// A fork child can report the loader's architecture. Only exec
	// replaces the architecture inherited at task creation.

    if (didExec) {
        _applySpawnExecOptionsLocked();
        ++_execCount;
        _execWitness.finish(_execTransaction);
        _execTransaction = 0;
        _execListener.reset();
        _execFailureSeen = false;
        _replacementInProgress = false;
        _execCheckinBlocked = false;
        std::lock_guard<std::mutex> fdLock(_procFdLock);
        _mapsFd.reset();
        invalidateCachedExecUuid();
    }
	if (mainThread) {
		_mainCheckinSeen = true;
		_openStartupLocked(didExec);
	}
	_pendingReplacement = false;
	_publishSandbox();
	_wakeExecWaitersLocked();
	const uint64_t execCount = _execCount;

	lock.unlock();
	// what the replaced image prepared for a child it never spawned
	dtape_spawn_port_actions_destroy(oldSpawnPorts);

	if (didExec) {
		// the image the process held IOSurfaces from is gone
		IOSurfaceRegistry::sharedInstance().forgetProcess(id());

		// notify listeners that we have exec'd (i.e. been replaced)
		_notifyListeningKqchannels(NOTE_EXEC, 0, execCount);
	} else {
		// notify the parent process (if we have one) that we've arrived
		if (auto parent = _parentProcess.lock()) {
			bool notified = false;
			{
				// Parent death and exec retire this semaphore under the same lock.
				std::shared_lock parentLock(parent->_rwlock);
				if (!parent->_dead && parent->_dtapeForkWaitSemaphore) {
					dtape_semaphore_up(parent->_dtapeForkWaitSemaphore);
					notified = true;
				}
			}
			if (notified) {
				parent->_notifyListeningKqchannels(NOTE_FORK, nsid());
			}
		}
	}
	return 0;
};

void DarlingServer::Process::_applySpawnExecOptionsLocked() {
	_imageLaunchRequirement.clear();
	if (!_execSpawnOptions) {
		return;
	}
	_imageLaunchRequirement = std::move(_execSpawnOptions->launchRequirement);
	if (_execSpawnOptions->datalessPolicy) {
		_materializeDatalessFiles = *_execSpawnOptions->datalessPolicy;
	}
	if (auto* actions = _execSpawnOptions->portActions) {
		int error = dtape_spawn_port_actions_apply(_dtapeTask, actions);
		dtape_spawn_port_actions_destroy(actions);
		if (error != 0) {
			processLog.warning() << *this << ": Failed to apply spawn port actions after exec (" << error
				<< ")" << processLog.endLog;
		}
	}
	_execSpawnOptions.reset();
};

dtape_spawn_port_actions_t* DarlingServer::Process::_discardSpawnExecOptionsLocked() {
	auto* actions = _execSpawnOptions ? _execSpawnOptions->portActions : nullptr;
	_execSpawnOptions.reset();
	return actions;
};

void DarlingServer::Process::_markExecReplacement() {
    if (_pendingReplacement) return;
    _pendingReplacement = true;
    if (!_execPath.empty()) _executablePath = std::move(_execPath);
    _execPath.clear();
    _publishSandbox();
    clearRegisteredBackings();
    clearNamedMappings();
    {
        std::lock_guard<std::mutex> fdLock(_procFdLock);
        _mapsFd.reset();
    }
    invalidateCachedExecUuid();
    processLog.debug() << *this << ": accepted witnessed exec transaction " << _execTransaction << processLog.endLog;
    _sandboxForks.clear();
    XsimTokens::Service::get().retire(_watchBirthSequence);
    ++_sandboxGeneration;
}

Xsim::ExecWitness::Observation DarlingServer::Process::_resolveExecLocked() {
    auto observed = _execWitness.observe(_execTransaction);
    if (_execListener && !_execFailureSeen) {
        char byte;
        ssize_t count;
        do { count = read(_execListener->fd(), &byte, 1); } while (count < 0 && errno == EINTR);
        if (count > 0) _execFailureSeen = true;
        else if (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
            processLog.warning() << *this << ": cannot read exec listener: " << errno << processLog.endLog;
    }
    if (observed.state == Xsim::ExecWitness::State::Replaced) {
        _productionAppleMain = false;
        _catalogMain.reset(); _adhocMain.reset(); _signedLsdMain.reset(); _signedInstalldMain.reset(); _signedSpringBoardMain.reset(); _startupBinding.reset();
        dtape_sq_signing_changed(_dtapeTask);
        if (_execDarling) _markExecReplacement();
    } else if (_execFailureSeen && observed.state == Xsim::ExecWitness::State::OldMmActive && !observed.error) {
        // OldMmActive includes a genuine exec with a separate CLONE_VM retainer.
        // Keep the actual task/version; never infer target-mm equality or trust.
        _execWitness.finish(_execTransaction);
        _execTransaction = 0;
        _execListener.reset();
        _execPath.clear();
        if (auto* actions = _discardSpawnExecOptionsLocked()) {
            // releasing port rights needs a microthread and must not run under _rwlock
            Thread::kernelAsync([actions]() { dtape_spawn_port_actions_destroy(actions); });
        }
        _execCheckinBlocked = true;
        if (!_execWaiters.empty()) {
            if (Thread::currentThread() != nullptr) {
                _wakeExecWaitersLocked();
            } else {
                _scheduleWakeExecWaiters();
            }
        }
    }
    return observed;
}

int DarlingServer::Process::prepareExec(bool darling, uint64_t& transaction, std::shared_ptr<FD> listener,
        const struct xsim_credentials* execCredential, std::string path, std::optional<SpawnExecOptions> options) {
    std::unique_lock lock(_rwlock);
    if (_dead) return -ESRCH;
    if (_replacementInProgress) return -EBUSY;
    // A failed exec can return to its caller before the HangUp callback runs.
    // Drain its available failure byte before admitting a subsequent Checkout.
    if (_execTransaction) _resolveExecLocked();
    if (_execTransaction || _pendingReplacement) return -EBUSY;
    // Only a Darling image checks in again to receive the options.
    if (options && !darling) return -EINVAL;
    uintptr_t address = 0;
    int error = _execWitness.executableAddress(address);
    if (!error) error = _execWitness.prepare(address, transaction);
    if (error) return -error;
    // A prepared replacement has not executed. STATUS refuses while the
    // transaction is unresolved; a proven failure preserves this old record.
    _execTransaction = transaction;
    _execDarling = darling;
    _execPath = std::move(path);
    _execCredentialSet = execCredential != nullptr;
    if (execCredential) _execCredential = *execCredential;
    _execListener = std::move(listener);
    _execFailureSeen = false;
    _execSpawnOptions = std::move(options);
    _spawnPortsEligible = false;
    processLog.debug() << *this << ": prepared witnessed exec transaction " << transaction << processLog.endLog;
    return 0;
}

void DarlingServer::Process::execListenerResult(uint64_t transaction) {
    bool nonDarlingReplacement = false;
    {
        std::unique_lock lock(_rwlock);
        if (_dead || _replacementInProgress) return;
        if (!transaction || transaction != _execTransaction) {
            processLog.debug() << *this << ": ignored stale exec listener transaction " << transaction
                << " current=" << _execTransaction << processLog.endLog;
            return;
        }
        auto observed = _resolveExecLocked();
        if (observed.state == Xsim::ExecWitness::State::Replaced && !_execDarling)
            nonDarlingReplacement = true;
        processLog.debug() << *this << ": exec transaction " << transaction
            << " listener_failure=" << _execFailureSeen << " witness=" << static_cast<int>(observed.state)
            << " error=" << observed.error << processLog.endLog;
    }
    if (nonDarlingReplacement) notifyDead();
}

void DarlingServer::Process::cancelExec(uint64_t transaction) {
	std::unique_lock lock(_rwlock);
	if (!transaction || transaction != _execTransaction || _replacementInProgress) {
		return; // its listener reported the failure first
	}
	// The caller is the old image, so the execve failed whether or not its failure byte has been read.
	_execFailureSeen = true;
	_resolveExecLocked();
}

void DarlingServer::Process::registerKqchan(std::shared_ptr<Kqchan> kqchan) {
	std::unique_lock lock(_rwlock);

	_kqchannels[kqchan->_idForProcess()] = kqchan;
};

void DarlingServer::Process::unregisterKqchan(std::shared_ptr<Kqchan> kqchan) {
	std::unique_lock lock(_rwlock);

	_kqchannels.erase(kqchan->_idForProcess());
};

void DarlingServer::Process::_wakeExecWaitersLocked() {
	if (_execWaiters.empty()) {
		return;
	}
	auto waiters = std::move(_execWaiters);
	_execWaiters.clear();
	for (auto* sem : waiters) {
		dtape_semaphore_up(sem);
	}
}

void DarlingServer::Process::_scheduleWakeExecWaiters() {
	Thread::kernelAsync([self = shared_from_this()]() {
		std::unique_lock lock(self->_rwlock);
		self->_wakeExecWaitersLocked();
	});
}

bool DarlingServer::Process::waitForChildAfterFork() {
	// An interrupted wait did not consume a child-arrival notification.
	return dtape_semaphore_down_simple(_dtapeForkWaitSemaphore);
};

dtape_task_t* DarlingServer::Process::lookupTask(bool retain, bool waitForExec) {
	{
		std::shared_lock sharedLock(_rwlock);
		const bool needsWait = waitForExec && !_dead &&
			((_execTransaction != 0 && _execDarling) || _pendingReplacement || _replacementInProgress);
		if (!needsWait) {
			if (_dead || !_dtapeTask) {
				return nullptr;
			}
			if (retain) {
				dtape_task_retain(_dtapeTask);
			}
			return _dtapeTask;
		}
	}
	std::unique_lock lock(_rwlock);
	if (waitForExec) {
		auto curThread = Thread::currentThread();
		auto curProc = curThread ? curThread->process() : nullptr;
		auto kernelProc = Process::kernelProcess();
		dtape_task_t* kernelTask = kernelProc ? kernelProc->_dtapeTask : nullptr;
		if (curThread && curProc && curProc.get() != this && kernelTask) {
			bool stopWaiting = false;
			while (!_dead &&
			       ((_execTransaction != 0 && _execDarling) || _pendingReplacement || _replacementInProgress) &&
			       !stopWaiting) {
				dtape_semaphore_t* sem = dtape_semaphore_create(kernelTask, 0);
				if (!sem) {
					break;
				}
				_execWaiters.push_back(sem);
				lock.unlock();
				auto waitRes = dtape_semaphore_down_timeout_ms(sem, 5000);
				lock.lock();
				auto it = std::find(_execWaiters.begin(), _execWaiters.end(), sem);
				if (it != _execWaiters.end()) {
					_execWaiters.erase(it);
				}
				lock.unlock();
				dtape_semaphore_destroy(sem);
				lock.lock();
				if (waitRes != dtape_semaphore_wait_result_ok) {
					stopWaiting = true;
				}
			}
		}
	}
	if (_dead || !_dtapeTask) {
		return nullptr;
	}
	if (retain) {
		dtape_task_retain(_dtapeTask);
	}
	return _dtapeTask;
}

void DarlingServer::Process::registerListeningKqchan(std::shared_ptr<Kqchan::Process> kqchan, bool sinceFork) {
	std::unique_lock lock(_rwlock);
	// Linux replaces the image at execve(), but the new image checks in later. A parent that
	// attaches right after posix_spawn() must not see the exec that started its child as a new one.
	if (!sinceFork) {
		if (_execTransaction) _resolveExecLocked();
		kqchan->_execsBeforeAttach = _execCount + ((_pendingReplacement || _replacementInProgress) ? 1 : 0);
	}
	uintptr_t id = static_cast<std::shared_ptr<Kqchan>>(kqchan)->_idForProcess();
	_listeningKqchannels[id] = kqchan;
};

void DarlingServer::Process::unregisterListeningKqchan(uintptr_t kqchanID) {
	std::unique_lock lock(_rwlock);
	_listeningKqchannels.erase(kqchanID);
};

void DarlingServer::Process::_notifyListeningKqchannels(uint32_t event, int64_t data, uint64_t execCount) {
	decltype(_listeningKqchannels) listeningKqchannels;

	// we do NOT want to be holding our rwlock when we notify the kqchannels; that can lead to deadlocks
	{
		std::shared_lock lock(_rwlock);
		listeningKqchannels = _listeningKqchannels;
	}

	for (auto& [id, maybeKqchan]: listeningKqchannels) {
		auto kqchan = maybeKqchan.lock();

		if (!kqchan) {
			continue;
		}

		if (event == NOTE_EXEC && kqchan->_execsBeforeAttach >= execCount) {
			continue;
		}

		kqchan->_notify(event, data);
	}
};

bool DarlingServer::Process::is64Bit() const {
	return _architecture == Architecture::x86_64 || _architecture == Architecture::ARM64;
};

DarlingServer::Process::Architecture DarlingServer::Process::architecture() const {
	return _architecture;
};

void DarlingServer::Process::logToStream(Log::Stream& stream) const {
	stream << "[P:" << _pid << "(" << _nspid << ")]";
};

DarlingServer::Process::MemoryInfo DarlingServer::Process::memoryInfo() const {
	if (isDead()) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call memoryInfo");
	}

	MemoryInfo info = {};
	std::ifstream file("/proc/" + std::to_string(_pid) + "/status");

	// Lines such as "RssAnon:	  123456 kB". A zombie has none of them.
	for (std::string line; std::getline(file, line);) {
		auto colon = line.find(':');
		if (colon == std::string::npos) {
			continue;
		}
		auto name = line.substr(0, colon);
		uint64_t size = strtoull(line.c_str() + colon + 1, nullptr, 10) * 1024;
		if (name == "VmSize") {
			info.virtualSize = size;
		} else if (name == "VmHWM") {
			info.residentPeak = size;
		} else if (name == "VmRSS") {
			info.residentSize = size;
		} else if (name == "RssAnon" || name == "RssShmem") {
			info.internalSize += size;
		} else if (name == "RssFile") {
			info.externalSize = size;
		} else if (name == "VmSwap") {
			info.swappedSize = size;
		}
	}

	// CHECKME: can different processes have different page sizes on Linux?
	info.pageSize = sysconf(_SC_PAGESIZE);

	// TODO
	info.regionCount = 0;

	return info;
};

static bool parseMapsHex(const char*& p, const char* end, uint64_t& out) {
	if (p >= end) {
		return false;
	}
	uint64_t val = 0;
	size_t digits = 0;
	while (p < end) {
		unsigned char c = static_cast<unsigned char>(*p);
		unsigned digit;
		if (c >= '0' && c <= '9') {
			digit = static_cast<unsigned>(c - '0');
		} else if (c >= 'a' && c <= 'f') {
			digit = static_cast<unsigned>(c - 'a' + 10);
		} else if (c >= 'A' && c <= 'F') {
			digit = static_cast<unsigned>(c - 'A' + 10);
		} else {
			break;
		}
		val = (val << 4) | digit;
		++p;
		++digits;
	}
	if (digits == 0) {
		return false;
	}
	out = val;
	return true;
}

static bool parseMapsDec(const char*& p, const char* end, uint64_t& out) {
	if (p >= end) {
		return false;
	}
	uint64_t val = 0;
	size_t digits = 0;
	while (p < end) {
		unsigned char c = static_cast<unsigned char>(*p);
		if (c < '0' || c > '9') {
			break;
		}
		val = val * 10ULL + static_cast<uint64_t>(c - '0');
		++p;
		++digits;
	}
	if (digits == 0) {
		return false;
	}
	out = val;
	return true;
}

static bool parseMapsLineSlice(const char* p, const char* lineEnd, uintptr_t& startAddress, uintptr_t& endAddress, std::string_view* permsOut = nullptr, uint64_t* mapOffsetOut = nullptr, uint32_t* devMajorOut = nullptr, uint32_t* devMinorOut = nullptr, uint64_t* inodeOut = nullptr) {
	uint64_t start = 0;
	uint64_t end = 0;
	if (!parseMapsHex(p, lineEnd, start) || p >= lineEnd || *p != '-') {
		return false;
	}
	++p;
	if (!parseMapsHex(p, lineEnd, end)) {
		return false;
	}

	startAddress = static_cast<uintptr_t>(start);
	endAddress = static_cast<uintptr_t>(end);

	if (!permsOut && !mapOffsetOut && !devMajorOut && !devMinorOut && !inodeOut) {
		return true;
	}

	if (p >= lineEnd || (*p != ' ' && *p != '\t')) {
		return false;
	}
	while (p < lineEnd && (*p == ' ' || *p == '\t')) {
		++p;
	}

	const char* permsStart = p;
	while (p < lineEnd && (*p == 'r' || *p == 'w' || *p == 'x' || *p == 'p' || *p == 's' || *p == '-')) {
		++p;
	}
	if (p == permsStart) {
		return false;
	}
	if (permsOut) {
		*permsOut = std::string_view(permsStart, static_cast<size_t>(p - permsStart));
	}

	if (p >= lineEnd || (*p != ' ' && *p != '\t')) {
		return false;
	}
	while (p < lineEnd && (*p == ' ' || *p == '\t')) {
		++p;
	}

	uint64_t offset = 0;
	if (!parseMapsHex(p, lineEnd, offset)) {
		return false;
	}
	if (mapOffsetOut) {
		*mapOffsetOut = offset;
	}

	if (!devMajorOut && !devMinorOut && !inodeOut) {
		return true;
	}

	if (p >= lineEnd || (*p != ' ' && *p != '\t')) {
		return false;
	}
	while (p < lineEnd && (*p == ' ' || *p == '\t')) {
		++p;
	}
	uint64_t devMajor = 0;
	if (!parseMapsHex(p, lineEnd, devMajor) || p >= lineEnd || *p != ':') {
		return false;
	}
	++p;
	uint64_t devMinor = 0;
	if (!parseMapsHex(p, lineEnd, devMinor)) {
		return false;
	}

	if (p >= lineEnd || (*p != ' ' && *p != '\t')) {
		return false;
	}
	while (p < lineEnd && (*p == ' ' || *p == '\t')) {
		++p;
	}
	uint64_t inode = 0;
	if (!parseMapsDec(p, lineEnd, inode)) {
		return false;
	}

	if (devMajorOut) {
		*devMajorOut = static_cast<uint32_t>(devMajor);
	}
	if (devMinorOut) {
		*devMinorOut = static_cast<uint32_t>(devMinor);
	}
	if (inodeOut) {
		*inodeOut = inode;
	}
	return true;
}

template <class Callback>
static void scanProcessMaps(pid_t pid, Callback&& callback) {
	char path[64];
	std::snprintf(path, sizeof(path), "/proc/%d/maps", static_cast<int>(pid));
	int fd = ::open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		return;
	}
	std::vector<char> buf(65536);
	size_t used = 0;
	bool stop = false;
	for (;;) {
		if (used == buf.size()) {
			if (buf.size() >= 1024u * 1024u) {
				break;
			}
			buf.resize(buf.size() * 2);
		}
		ssize_t n = ::read(fd, buf.data() + used, buf.size() - used);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			break;
		}
		const size_t avail = used + static_cast<size_t>(n);
		const char* cur = buf.data();
		const char* limit = buf.data() + avail;
		while (cur < limit) {
			const void* nlPtr = std::memchr(cur, '\n', static_cast<size_t>(limit - cur));
			if (!nlPtr && n > 0) {
				break;
			}
			const char* lineEnd = nlPtr ? static_cast<const char*>(nlPtr) : limit;
			if (!callback(cur, lineEnd)) {
				stop = true;
				break;
			}
			cur = nlPtr ? (lineEnd + 1) : limit;
		}
		if (stop || n == 0) {
			break;
		}
		used = static_cast<size_t>(limit - cur);
		if (used > 0 && cur != buf.data()) {
			std::memmove(buf.data(), cur, used);
		}
	}
	::close(fd);
}

std::shared_ptr<DarlingServer::FD> DarlingServer::Process::cachedProcMapsFdLocked() const {
	if (_pid <= 0 || _dead) {
		return nullptr;
	}
	{
		std::lock_guard<std::mutex> fdLock(_procFdLock);
		if (_mapsFd) {
			return _mapsFd;
		}
	}
	int fd = Xsim::openProcMapsFd(_pid);
	if (fd < 0) {
		return nullptr;
	}
	auto holder = std::make_shared<FD>(fd);
	if (_dead) {
		return nullptr;
	}
	std::shared_ptr<FD> result;
	{
		std::lock_guard<std::mutex> fdLock(_procFdLock);
		if (!_mapsFd) {
			_mapsFd = holder;
		}
		result = _mapsFd;
	}
	if (_dead) {
		std::lock_guard<std::mutex> fdLock(_procFdLock);
		_mapsFd.reset();
		return nullptr;
	}
	return result;
};

std::shared_ptr<DarlingServer::FD> DarlingServer::Process::cachedProcMapsFd() const {
	if (_pid <= 0 || isDead()) {
		return nullptr;
	}
	{
		std::lock_guard<std::mutex> fdLock(_procFdLock);
		if (_mapsFd) {
			return _mapsFd;
		}
	}
	int fd = Xsim::openProcMapsFd(_pid);
	if (fd < 0) {
		return nullptr;
	}
	auto holder = std::make_shared<FD>(fd);
	if (isDead()) {
		return nullptr;
	}
	std::shared_ptr<FD> result;
	{
		std::lock_guard<std::mutex> fdLock(_procFdLock);
		if (!_mapsFd) {
			_mapsFd = holder;
		}
		result = _mapsFd;
	}
	if (isDead()) {
		std::lock_guard<std::mutex> fdLock(_procFdLock);
		_mapsFd.reset();
		return nullptr;
	}
	return result;
};

void DarlingServer::Process::invalidateProcMapsFd(const std::shared_ptr<FD>& stale) const {
	std::lock_guard<std::mutex> fdLock(_procFdLock);
	if (_mapsFd == stale) {
		_mapsFd.reset();
	}
};

bool DarlingServer::Process::getCachedExecUuid(CachedExecUuid& out) const {
	std::lock_guard<std::mutex> lock(_execUuidLock);
	if (!_cachedExecUuid.valid) {
		return false;
	}
	out = _cachedExecUuid;
	return true;
};

void DarlingServer::Process::setCachedExecUuid(const CachedExecUuid& in) const {
	std::lock_guard<std::mutex> lock(_execUuidLock);
	_cachedExecUuid = in;
	_cachedExecUuid.valid = true;
};

void DarlingServer::Process::invalidateCachedExecUuid() const {
	std::lock_guard<std::mutex> lock(_execUuidLock);
	_cachedExecUuid = CachedExecUuid{};
};

std::shared_ptr<DarlingServer::FD> DarlingServer::Process::cachedLinuxPidFd() const {
	if (_pid <= 0 || isDead()) {
		return nullptr;
	}
	{
		std::lock_guard<std::mutex> fdLock(_procFdLock);
		if (_linuxPidFd) {
			return _linuxPidFd;
		}
	}
	int fd = static_cast<int>(::syscall(SYS_pidfd_open, _pid, 0U));
	if (fd < 0) {
		return nullptr;
	}
	auto holder = std::make_shared<FD>(fd);
	if (isDead()) {
		return nullptr;
	}
	std::shared_ptr<FD> result;
	{
		std::lock_guard<std::mutex> fdLock(_procFdLock);
		if (!_linuxPidFd) {
			_linuxPidFd = holder;
		}
		result = _linuxPidFd;
	}
	if (isDead()) {
		std::lock_guard<std::mutex> fdLock(_procFdLock);
		_linuxPidFd.reset();
		return nullptr;
	}
	return result;
};

int DarlingServer::Process::registerBackingFd(uintptr_t address, uint64_t size, int fd) {
	struct LocalFdGuard {
		int fd;
		~LocalFdGuard() {
			if (fd >= 0) {
				::close(fd);
			}
		}
		int release() {
			int out = fd;
			fd = -1;
			return out;
		}
	} owned{fd};

	(void)size;
	if (owned.fd < 0 || address == 0 || (address & 4095ULL) != 0) {
		return -EINVAL;
	}
	if (isDead() || _pid <= 0) {
		return -ESRCH;
	}
	int fl = ::fcntl(owned.fd, F_GETFL);
	if (fl < 0) {
		return -EBADF;
	}
	int acc = fl & O_ACCMODE;
	if (acc == O_WRONLY) {
		return -EINVAL;
	}
	const bool fdWritable = (acc == O_RDWR);

	Xsim::xsim_procmap_query q{};
	auto qres = Xsim::ProcmapQueryResult::Unsupported;
	if (Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
		if (auto mapsFd = cachedProcMapsFd()) {
			qres = Xsim::procmapQueryFd(mapsFd->fd(), static_cast<uint64_t>(address), 0, q);
			if (qres == Xsim::ProcmapQueryResult::Unsupported &&
					Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
				invalidateProcMapsFd(mapsFd);
				qres = Xsim::procmapQueryPid(_pid, static_cast<uint64_t>(address), 0, q);
			}
		} else {
			qres = Xsim::ProcmapQueryResult::NotFound;
		}
	}
	if (qres == Xsim::ProcmapQueryResult::Unsupported) {
		return -ENOSYS;
	}
	if (qres == Xsim::ProcmapQueryResult::NotFound) {
		return -EFAULT;
	}
	if ((q.vma_flags & Xsim::kProcmapQueryVmaShared) == 0 || q.inode == 0) {
		return -EINVAL;
	}

	struct stat st{};
	if (::fstat(owned.fd, &st) != 0) {
		return -EBADF;
	}
	Xsim::MapFileIdentity idCache{};
	if (!Xsim::mapEntryMatchesFd(owned.fd, st, q.dev_major, q.dev_minor, q.inode, idCache)) {
		return -EINVAL;
	}
	::fcntl(owned.fd, F_SETFD, FD_CLOEXEC);

	auto fdObj = std::make_shared<FD>(owned.release());
	std::shared_ptr<FD> oldFd;
	bool needPrune = false;
	const RegisteredBackingKey key{q.dev_major, q.dev_minor, q.inode};
	{
		std::lock_guard<std::mutex> lock(_backingCacheLock);
		auto it = _registeredBackings.find(key);
		if (it != _registeredBackings.end()) {
			if (fdWritable && !it->second.writable) {
				oldFd = std::move(it->second.fd);
				it->second.fd = std::move(fdObj);
				it->second.writable = true;
			}
		} else {
			_registeredBackings.emplace(key, RegisteredBackingEntry{std::move(fdObj), fdWritable});
			needPrune = (_registeredBackings.size() >= _registeredBackingsPruneWatermark);
		}
	}
	oldFd.reset();
	fdObj.reset();
	if (isDead()) {
		clearRegisteredBackings();
		return -ESRCH;
	}
	if (needPrune && !_backingPruneInFlight.exchange(true, std::memory_order_acq_rel)) {
		Thread::kernelAsync([self = shared_from_this()]() {
			self->pruneRegisteredBackings();
			self->_backingPruneInFlight.store(false, std::memory_order_release);
		});
	}
	return 0;
}

void DarlingServer::Process::pruneRegisteredBackings() {
	if (isDead() || _pid <= 0) {
		return;
	}
	std::vector<Xsim::RegionVmaIdentity> keys;
	{
		std::lock_guard<std::mutex> lock(_backingCacheLock);
		if (_registeredBackings.empty()) {
			return;
		}
		keys.reserve(_registeredBackings.size());
		for (const auto& [k, _] : _registeredBackings) {
			keys.push_back(Xsim::RegionVmaIdentity{
				k.devMajor,
				k.devMinor,
				static_cast<unsigned long long>(k.inode),
				k.inode != 0,
			});
		}
	}
	std::unique_ptr<bool[]> keep(new bool[keys.size()]);
	for (size_t i = 0; i < keys.size(); ++i) {
		keep[i] = true;
	}
	auto mapsFd = cachedProcMapsFd();
	Xsim::filterMappedSharedVmaInodes(_pid, keys.data(), keep.get(), keys.size(), mapsFd ? mapsFd->fd() : -1);

	std::vector<std::shared_ptr<FD>> toDrop;
	{
		std::lock_guard<std::mutex> lock(_backingCacheLock);
		for (size_t i = 0; i < keys.size(); ++i) {
			if (!keep[i]) {
				const RegisteredBackingKey k{keys[i].devMajor, keys[i].devMinor, static_cast<uint64_t>(keys[i].inode)};
				auto it = _registeredBackings.find(k);
				if (it != _registeredBackings.end()) {
					toDrop.push_back(std::move(it->second.fd));
					_registeredBackings.erase(it);
				}
			}
		}
		const size_t nextWm = _registeredBackings.size() + 128;
		_registeredBackingsPruneWatermark = nextWm < 256 ? 256 : nextWm;
	}
}

void DarlingServer::Process::cacheRegisteredBackingFd(uint32_t devMajor, uint32_t devMinor, uint64_t inode, int fd, bool writable) {
	if (fd < 0) {
		return;
	}
	if (inode == 0 || isDead()) {
		::close(fd);
		return;
	}
	auto fdObj = std::make_shared<FD>(fd);
	std::shared_ptr<FD> oldFd;
	bool triggerAsyncPrune = false;
	const RegisteredBackingKey key{devMajor, devMinor, inode};
	{
		std::lock_guard<std::mutex> lock(_backingCacheLock);
		auto it = _registeredBackings.find(key);
		if (it != _registeredBackings.end()) {
			if (writable && !it->second.writable) {
				oldFd = std::move(it->second.fd);
				it->second.fd = std::move(fdObj);
				it->second.writable = true;
			}
		} else {
			_registeredBackings.emplace(key, RegisteredBackingEntry{std::move(fdObj), writable});
			if (_registeredBackings.size() >= _registeredBackingsPruneWatermark &&
					!_backingPruneInFlight.exchange(true, std::memory_order_acq_rel)) {
				triggerAsyncPrune = true;
			}
		}
	}
	oldFd.reset();
	fdObj.reset();
	if (isDead()) {
		clearRegisteredBackings();
		if (triggerAsyncPrune) {
			_backingPruneInFlight.store(false, std::memory_order_release);
		}
		return;
	}
	if (triggerAsyncPrune) {
		std::thread([self = shared_from_this()]() {
			if (!self->isDead()) {
				self->pruneRegisteredBackings();
			}
			self->_backingPruneInFlight.store(false, std::memory_order_release);
		}).detach();
	}
}

bool DarlingServer::Process::hasRegisteredBacking(uint32_t devMajor, uint32_t devMinor, uint64_t inode, bool writable) const {
	if (inode == 0) {
		return false;
	}
	std::lock_guard<std::mutex> lock(_backingCacheLock);
	const RegisteredBackingKey key{devMajor, devMinor, inode};
	auto it = _registeredBackings.find(key);
	if (it == _registeredBackings.end()) {
		return false;
	}
	return !writable || it->second.writable;
}

int DarlingServer::Process::lookupRegisteredBackingFd(uint32_t devMajor, uint32_t devMinor, uint64_t inode, bool writable) const {
	if (inode == 0) {
		return -1;
	}
	std::shared_ptr<FD> holder;
	bool entryWritable = false;
	{
		std::lock_guard<std::mutex> lock(_backingCacheLock);
		const RegisteredBackingKey key{devMajor, devMinor, inode};
		auto it = _registeredBackings.find(key);
		if (it == _registeredBackings.end()) {
			return -1;
		}
		if (writable && !it->second.writable) {
			return -1;
		}
		holder = it->second.fd;
		entryWritable = it->second.writable;
	}
	if (!holder || holder->fd() < 0) {
		return -1;
	}
	if (!writable && entryWritable) {
		return Xsim::reopenDescriptorReadonly(holder->fd());
	}
	return ::fcntl(holder->fd(), F_DUPFD_CLOEXEC, 0);
}

void DarlingServer::Process::clearRegisteredBackings() {
	std::unordered_map<RegisteredBackingKey, RegisteredBackingEntry, RegisteredBackingKeyHash> dropped;
	{
		std::lock_guard<std::mutex> lock(_backingCacheLock);
		dropped.swap(_registeredBackings);
		_registeredBackingsPruneWatermark = 256;
	}
}

bool DarlingServer::Process::namedMappingOverlap(uint64_t address, uint64_t size) const {
	if (size > UINT64_MAX - address) {
		return false;
	}
	std::lock_guard<std::mutex> lock(_namedMappingsLock);
	for (const auto& entry : _namedMappings) {
		if (address < entry.address + entry.size && entry.address < address + size) {
			return true;
		}
	}
	return false;
}

bool DarlingServer::Process::namedMappingHasPartialOverlap(uint64_t start, uint64_t end) const {
	std::lock_guard<std::mutex> lock(_namedMappingsLock);
	for (const auto& entry : _namedMappings) {
		if (start < entry.address + entry.size && entry.address < end &&
				(start > entry.address || end < entry.address + entry.size)) {
			return true;
		}
	}
	return false;
}

void DarlingServer::Process::namedMappingAdd(uint64_t address, uint64_t size, int maximum) {
	std::lock_guard<std::mutex> lock(_namedMappingsLock);
	_namedMappings.push_back(NamedMappingEntry{address, size, maximum});
}

void DarlingServer::Process::namedMappingRemoveCovered(uint64_t start, uint64_t end) {
	std::lock_guard<std::mutex> lock(_namedMappingsLock);
	_namedMappings.erase(
		std::remove_if(_namedMappings.begin(), _namedMappings.end(), [start, end](const NamedMappingEntry& entry) {
			return start <= entry.address && entry.address + entry.size <= end;
		}),
		_namedMappings.end());
}

int DarlingServer::Process::namedMappingCheckProtect(uint64_t start, uint64_t size, bool setMaximum, int newProtection) const {
	if (size > UINT64_MAX - start) {
		return 0;
	}
	std::lock_guard<std::mutex> lock(_namedMappingsLock);
	for (const auto& entry : _namedMappings) {
		if (start < entry.address + entry.size && entry.address < start + size) {
			if (setMaximum) {
				return 46; // KERN_NOT_SUPPORTED
			}
			if ((newProtection & ~entry.maximum) != 0) {
				return 2; // KERN_PROTECTION_FAILURE
			}
		}
	}
	return 0;
}

int DarlingServer::Process::untrackNamedMappingVerified(uint64_t address, uint64_t size) {
	if (size == 0 || (address & 4095ULL) != 0 || (size & 4095ULL) != 0 || address > UINT64_MAX - size) {
		return -EINVAL;
	}
	if (isDead() || _pid <= 0) {
		return -ESRCH;
	}
	const uint64_t end = address + size;
	if (namedMappingHasPartialOverlap(address, end)) {
		return -ENOTSUP;
	}
	if (!Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
		return -ENOSYS;
	}
	uint64_t cursor = address;
	while (cursor < end) {
		Xsim::xsim_procmap_query q{};
		auto qres = Xsim::ProcmapQueryResult::Unsupported;
		if (auto mapsFd = cachedProcMapsFd()) {
			qres = Xsim::procmapQueryFd(mapsFd->fd(), cursor, Xsim::kProcmapQueryCoveringOrNextVma, q);
			if (qres == Xsim::ProcmapQueryResult::Unsupported &&
					Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
				invalidateProcMapsFd(mapsFd);
				qres = Xsim::procmapQueryPid(_pid, cursor, Xsim::kProcmapQueryCoveringOrNextVma, q);
			}
		} else {
			qres = Xsim::ProcmapQueryResult::NotFound;
		}
		if (qres == Xsim::ProcmapQueryResult::Unsupported) {
			return -ENOSYS;
		}
		if (qres == Xsim::ProcmapQueryResult::NotFound || q.vma_start >= end) {
			break;
		}
		const uint64_t permMask = Xsim::kProcmapQueryVmaReadable |
			Xsim::kProcmapQueryVmaWritable |
			Xsim::kProcmapQueryVmaExecutable |
			Xsim::kProcmapQueryVmaShared;
		const bool isAnonGuard = (q.vma_flags & permMask) == 0 &&
			q.inode == 0 && q.dev_major == 0 && q.dev_minor == 0;
		if (!isAnonGuard || q.vma_end <= cursor) {
			return -EBUSY;
		}
		cursor = q.vma_end;
	}
	namedMappingRemoveCovered(address, end);
	return 0;
}

void DarlingServer::Process::clearNamedMappings() {
	std::lock_guard<std::mutex> lock(_namedMappingsLock);
	_namedMappings.clear();
}

bool DarlingServer::Process::recordCopyArenaHold(uint64_t arenaId, uint32_t slotIdx) {
	if (arenaId == 0) {
		return false;
	}
	std::lock_guard<std::mutex> lock(_copyArenaHoldsMutex);
	if (_copyArenaRetired) {
		return false;
	}
	auto& count = _heldCopyArenaSlots[CopyArenaSlotKey{arenaId, slotIdx}];
	count++;
	return true;
}

void DarlingServer::Process::releaseCopyArenaHolds(const std::pair<uint64_t, uint32_t>* items, size_t count) {
	if (!items || count == 0) {
		return;
	}
	std::vector<std::pair<uint64_t, uint32_t>> toRelease;
	toRelease.reserve(count);
	{
		std::lock_guard<std::mutex> lock(_copyArenaHoldsMutex);
		for (size_t i = 0; i < count; ++i) {
			CopyArenaSlotKey key{items[i].first, items[i].second};
			auto it = _heldCopyArenaSlots.find(key);
			if (it != _heldCopyArenaSlots.end() && it->second > 0) {
				toRelease.push_back(items[i]);
				if (it->second == 1) {
					_heldCopyArenaSlots.erase(it);
				} else {
					it->second--;
				}
			}
		}
	}
	for (const auto& item : toRelease) {
		dtape_copy_arena_slot_release_by_id(item.first, item.second);
	}
}

void DarlingServer::Process::releaseAllCopyArenaResources(dtape_task_t* ownerTask, bool retire) {
	std::unordered_map<CopyArenaSlotKey, uint32_t, CopyArenaSlotKeyHash> dropped;
	{
		std::lock_guard<std::mutex> lock(_copyArenaHoldsMutex);
		if (retire) {
			_copyArenaRetired = true;
		}
		dropped.swap(_heldCopyArenaSlots);
	}
	for (const auto& [key, count] : dropped) {
		for (uint32_t i = 0; i < count; ++i) {
			dtape_copy_arena_slot_release_by_id(key.arenaId, key.slotIdx);
		}
	}
	if (ownerTask) {
		dtape_copy_arena_release_owner(ownerTask);
	}
}

bool DarlingServer::Process::hasPendingReplacement() const {
	std::shared_lock lock(_rwlock);
	return _pendingReplacement || _replacementInProgress || _execTransaction != 0;
};

DarlingServer::Process::MemoryRegionInfo DarlingServer::Process::memoryRegionInfo(uintptr_t address) const {
	if (isDead()) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call memoryRegionInfo");
	}

	MemoryRegionInfo info;
	static const long kPageSize = ::sysconf(_SC_PAGESIZE);
	Xsim::xsim_procmap_query q{};
	auto qres = Xsim::ProcmapQueryResult::Unsupported;
	if (Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
		if (auto mapsFd = cachedProcMapsFd()) {
			qres = Xsim::procmapQueryFd(mapsFd->fd(), static_cast<uint64_t>(address), 0, q);
			if (qres == Xsim::ProcmapQueryResult::Unsupported &&
					Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
				invalidateProcMapsFd(mapsFd);
				qres = Xsim::procmapQueryPid(_pid, static_cast<uint64_t>(address), 0, q);
			}
		} else {
			qres = Xsim::ProcmapQueryResult::NotFound;
		}
	}
	if (qres == Xsim::ProcmapQueryResult::Found) {
		info.startAddress = static_cast<uintptr_t>(q.vma_start);
		info.pageCount = (q.vma_end - q.vma_start) / kPageSize;
		info.protection = 0;
		if (q.vma_flags & Xsim::kProcmapQueryVmaReadable) {
			info.protection |= PROT_READ;
		}
		if (q.vma_flags & Xsim::kProcmapQueryVmaWritable) {
			info.protection |= PROT_WRITE;
		}
		if (q.vma_flags & Xsim::kProcmapQueryVmaExecutable) {
			info.protection |= PROT_EXEC;
		}
		info.shared = (q.vma_flags & Xsim::kProcmapQueryVmaShared) != 0;
		info.mapOffset = q.vma_offset;
		info.devMajor = q.dev_major;
		info.devMinor = q.dev_minor;
		info.inode = q.inode;
		return info;
	}
	// The gate area (e.g. x86 vsyscall) is present only in maps text.
	if (qres == Xsim::ProcmapQueryResult::NotFound && address < (UINT64_C(1) << 63)) {
		processLog.warning() << *this << ": Address 0x" << std::hex << address << " not found in \"/proc/" << std::dec << _pid << "/maps\"" << processLog.endLog;
		throw std::system_error(EFAULT, std::generic_category());
	}

	// Only heap-owned output crosses the suspension boundary. A discarded
	// fiber must not leave the blocking worker with a dangling reference.
	auto result = std::make_shared<std::optional<MemoryRegionInfo>>();
	Thread::runBlocking([pid = _pid, address, result] {
		scanProcessMaps(pid, [&](const char* lineStart, const char* lineEnd) {
			uintptr_t startAddr = 0;
			uintptr_t endAddr = 0;
			if (!parseMapsLineSlice(lineStart, lineEnd, startAddr, endAddr)) {
				processLog.warning() << "Encountered malformed `/proc/<pid>/maps` entry? Definitely a bug (on our part)." << processLog.endLog;
				return true;
			}
			if (startAddr > address) {
				return false;
			}
			if (endAddr <= address) {
				return true;
			}
			MemoryRegionInfo info{};
			std::string_view perms;
			if (!parseMapsLineSlice(lineStart, lineEnd, info.startAddress, endAddr, &perms, &info.mapOffset, &info.devMajor, &info.devMinor, &info.inode)) {
				processLog.warning() << "Encountered malformed `/proc/<pid>/maps` entry? Definitely a bug (on our part)." << processLog.endLog;
				return true;
			}
			info.pageCount = (endAddr - info.startAddress) / sysconf(_SC_PAGESIZE);
			info.protection = 0;
			if (perms.find('r') != std::string_view::npos) {
				info.protection |= PROT_READ;
			}
			if (perms.find('w') != std::string_view::npos) {
				info.protection |= PROT_WRITE;
			}
			if (perms.find('x') != std::string_view::npos) {
				info.protection |= PROT_EXEC;
			}
			info.shared = perms.find('s') != std::string_view::npos;
			*result = info;
			return false;
		});
	});

	if (*result) {
		return **result;
	}

	processLog.warning() << *this << ": Address 0x" << std::hex << address << " not found in \"/proc/" << std::dec << _pid << "/maps\"" << processLog.endLog;
	throw std::system_error(EFAULT, std::generic_category());
};

#if DSERVER_EXTENDED_DEBUG

void DarlingServer::Process::_registerName(uint32_t name, uintptr_t pointer) {
	std::unique_lock lock(_rwlock);
	_registeredNames[name] = pointer;
};

void DarlingServer::Process::_unregisterName(uint32_t name) {
	std::unique_lock lock(_rwlock);
	_registeredNames.erase(name);
};

void DarlingServer::Process::_addPortSetMember(dtape_port_set_id_t portSetID, dtape_port_id_t portID) {
	std::unique_lock lock(_rwlock);
	auto& members = _portSetMembers[portSetID];
	members.insert(portID);
};

void DarlingServer::Process::_removePortSetMember(dtape_port_set_id_t portSetID, dtape_port_id_t portID) {
	std::unique_lock lock(_rwlock);
	if (_portSetMembers.find(portSetID) != _portSetMembers.end()) {
		auto& members = _portSetMembers[portSetID];
		members.erase(portID);
		if (members.empty()) {
			_portSetMembers.erase(portSetID);
		}
	}
};

void DarlingServer::Process::_clearPortSet(dtape_port_set_id_t portSetID) {
	std::unique_lock lock(_rwlock);
	_portSetMembers.erase(portSetID);
};

#endif

std::shared_ptr<DarlingServer::Process> DarlingServer::Process::tracerProcess() const {
	std::shared_lock lock(_rwlock);
	return _tracerProcess.lock();
};

bool DarlingServer::Process::setTracerProcess(std::shared_ptr<Process> tracerProcess) {
	std::unique_lock lock(_rwlock);
	if (!_tracerProcess.expired()) {
		return false;
	}
	_tracerProcess = tracerProcess;
	return true;
};

bool DarlingServer::Process::clearTracerProcess(std::shared_ptr<Process> tracerProcess) {
	std::unique_lock lock(_rwlock);
	auto current = _tracerProcess.lock();
	if (current && current != tracerProcess) {
		return false;
	}
	_tracerProcess.reset();
	return true;
};

void DarlingServer::Process::_resetCodeSigningState() {
	static std::atomic<uint64_t> nextGeneration{1};
	auto config = SystemConfig::sharedInstance().current();

	memset(&_csState, 0, sizeof(_csState));
	_csState.version = DSERVER_CS_STATE_VERSION;
	_csState.size = sizeof(_csState);
	_csState.status = dserver_cs_status_unregistered;
	_csState.code_signing_policy = config.code_signing_policy;
	_csState.csr_active_config = config.csr_active_config;
	_csState.generation = nextGeneration++;
	_csImage = nullptr;
	_csMayRegister = false;
};

uint32_t DarlingServer::Process::guestUID() const {
	int uid = -1;
	std::shared_lock lock(_rwlock);
	dtape_task_uidgid(_dtapeTask, -1, -1, &uid, nullptr);
	return static_cast<uint32_t>(uid);
};

dserver_cs_state_t DarlingServer::Process::codeSigningState() const {
	std::shared_lock lock(_rwlock);
	auto state = _csState;
	state.audit_pidversion = !_dead && _dtapeTask ? dtape_task_pidversion(_dtapeTask) : 0;
	return state;
};

std::shared_ptr<const DarlingServer::CodeSigning::Image> DarlingServer::Process::codeSigningImage() const {
	std::shared_lock lock(_rwlock);
	return _csImage;
};

bool DarlingServer::Process::codeSigningImageForAuditVersion(uint32_t version, std::shared_ptr<const CodeSigning::Image>& image) const {
	std::shared_lock lock(_rwlock);
	if (version == 0 || _dead || !_dtapeTask || dtape_task_pidversion(_dtapeTask) != version) {
		return false;
	}
	image = _csImage;
	return true;
};

std::pair<uint64_t, std::vector<uint8_t>> DarlingServer::Process::imageLaunchRequirement() const {
	std::shared_lock lock(_rwlock);
	return {_csState.generation, _imageLaunchRequirement};
}

bool DarlingServer::Process::registerCodeSigningImage(std::shared_ptr<const CodeSigning::Image> image,
		std::optional<uint64_t> launchGeneration) {
	std::unique_lock lock(_rwlock);

	if (launchGeneration) {
		if (_imageLaunchRequirement.empty() || !_csMayRegister || *launchGeneration != _csState.generation) {
			return false;
		}
	} else if (!_imageLaunchRequirement.empty()) {
		return false;
	}

	// registering once per exec only matters when a code signing policy is in effect
	if (!image || (!_csMayRegister && (_csState.code_signing_policy == dserver_code_signing_policy_enforce ||
			image->maySetProcessResponsibility))) {
		return false;
	}
	_csMayRegister = false;

	auto policy = _csState.code_signing_policy;
	auto csr = _csState.csr_active_config;
	auto generation = _csState.generation;
	auto kept = CodeSigning::darlingFlagsKeptAcrossExec(_csState.darling_flags);

	_csState = image->state;
	_csState.code_signing_policy = policy;
	_csState.csr_active_config = csr;
	_csState.generation = generation;
	_csState.darling_flags = (image->state.darling_flags & DSERVER_CS_TRUST_STORE) | kept;
	_csImage = (image->state.status == dserver_cs_status_valid) ? image : nullptr;

	return true;
};

uint32_t DarlingServer::Process::updateCodeSigningFlags(uint32_t set, uint32_t clear) {
	std::unique_lock lock(_rwlock);

	// only a validly signed process has flags to change; clearing CS_VALID is permanent
	if (_csState.status == dserver_cs_status_valid) {
		_csState.flags = (_csState.flags | set) & ~clear;
	}

	return _csState.flags;
};

void DarlingServer::Process::denyAttach() {
	std::unique_lock lock(_rwlock);
	_csState.darling_flags |= DSERVER_CS_DENY_ATTACH;
};

void DarlingServer::Process::markSandboxed() {
	std::unique_lock lock(_rwlock);
	_csState.darling_flags |= DSERVER_CS_SANDBOXED;
};

std::shared_ptr<DarlingServer::Thread> DarlingServer::Process::_pickS2CThread(void) const {
	if (isDead()) {
		return nullptr;
	}

	// Checkout relinquishes the old RPC socket, including on exec. A retained
	// Thread object is not evidence that a client can still receive an S2C call.
	auto checksOut = [](const std::shared_ptr<Call>& call) {
		return call && (call->number() == Call::Number::Checkout || call->number() == Call::Number::SpawnExecCheckout);
	};
	auto eligible = [&checksOut](const std::shared_ptr<Thread>& thread) {
		if (!thread) return false;
		std::unique_lock lock(thread->_rwlock);
		return !thread->_dead && !thread->_terminating &&
			!checksOut(thread->_activeCall) && !checksOut(thread->_pendingCall);
	};

	auto current = Thread::currentThread();
	if (currentProcess().get() == this && eligible(current)) {
		return current;
	}

	// A kernel microthread receiving for a client thread (kqchan read) names it, or impersonates it.
	// That thread is the receiver of the message being copied out, and XNU copies
	// out-of-line memory into the receiver's own map from the receiving thread. Prefer
	// it over an arbitrary sibling, which may itself be impersonated and deferred by
	// another receive.
	if (current) {
		if (current->_channelMemoryTarget && current->_channelMemoryTarget->process().get() == this &&
		    eligible(current->_channelMemoryTarget)) {
			return current->_channelMemoryTarget;
		}
		if (auto impersonated = current->impersonatingThread()) {
			if (impersonated->process().get() == this && eligible(impersonated)) {
				return impersonated;
			}
		}
	}

	// Retain every candidate before releasing the process lock. Releasing a
	// last Thread reference invokes its destructor, which takes this same lock.
	std::vector<std::shared_ptr<Thread>> candidates;
	{
		std::shared_lock lock(_rwlock);
		candidates.reserve(_threads.size());
		for (const auto& [id, weakThread] : _threads) {
			candidates.emplace_back(weakThread.lock());
		}
	}
	for (const auto& thread : candidates) {
		if (eligible(thread)) return thread;
	}
	return nullptr;
};

std::string DarlingServer::Process::executablePath() const {
	std::shared_lock lock(_rwlock);
	return _executablePath;
};

uintptr_t DarlingServer::Process::knownMainHeader() const {
	std::shared_lock lock(_rwlock);
	return _startupBinding.receipt().header;
};

bool DarlingServer::Process::isSpringBoardProcess() const {
	std::shared_lock lock(_rwlock);
	return _signedSpringBoardMain.valid() ||
		_executablePath.find("SpringBoard") != std::string::npos;
};

std::string DarlingServer::Process::currentExecutablePath() {
	std::unique_lock lock(_rwlock);
	if (!_dead && _execTransaction) _resolveExecLocked();
	return _executablePath;
};

void DarlingServer::Process::setExecutablePath(std::string path) {
	std::unique_lock lock(_rwlock);
	_executablePath = std::move(path);
};

uint32_t DarlingServer::Process::executablePlatform() const {
	std::shared_lock lock(_rwlock);
	return _executablePlatform;
};

std::array<uint8_t, 16> DarlingServer::Process::executableUuid() const {
	std::shared_lock lock(_rwlock);
	return _executableUuid;
};

void DarlingServer::Process::setExecutableUuid(const std::array<uint8_t, 16>& uuid) {
	std::unique_lock lock(_rwlock);
	_executableUuid = uuid;
};

void DarlingServer::Process::setExecutablePlatform(uint32_t platform) {
	std::unique_lock lock(_rwlock);
	_executablePlatform = platform;
};

uintptr_t DarlingServer::Process::allocatePages(size_t pageCount, int protection, uintptr_t addressHint, bool fixed, bool overwrite) {
	auto thread = _pickS2CThread();

	if (!thread) {
		throw std::system_error(ESRCH, std::generic_category());
	}

	return thread->allocatePages(pageCount, protection, addressHint, fixed, overwrite);
};

void DarlingServer::Process::freePages(uintptr_t address, size_t pageCount) {
	auto thread = _pickS2CThread();

	if (!thread) {
		throw std::system_error(ESRCH, std::generic_category());
	}

	return thread->freePages(address, pageCount);
};

uintptr_t DarlingServer::Process::mapFile(int fd, size_t pageCount, int protection, uintptr_t addressHint, size_t pageOffset, bool fixed, bool overwrite) {
	auto thread = _pickS2CThread();

	if (!thread) {
		throw std::system_error(ESRCH, std::generic_category());
	}

	return thread->mapFile(fd, pageCount, protection, addressHint, pageOffset, fixed, overwrite);
};

void DarlingServer::Process::changeProtection(uintptr_t address, size_t pageCount, int protection) {
	auto thread = _pickS2CThread();

	if (!thread) {
		throw std::system_error(ESRCH, std::generic_category());
	}

	return thread->changeProtection(address, pageCount, protection);
};

void DarlingServer::Process::syncMemory(uintptr_t address, size_t size, int sync_flags) {
	auto thread = _pickS2CThread();

	if (!thread) {
		throw std::system_error(ESRCH, std::generic_category());
	}

	return thread->syncMemory(address, size, sync_flags);
};

uintptr_t DarlingServer::Process::getNextRegion(uintptr_t address) const {
	if (isDead()) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call getNextRegion");
	}

	if (address < UINT64_MAX && Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
		auto mapsFd = cachedProcMapsFd();
		if (!mapsFd) {
			return 0;
		}
		Xsim::xsim_procmap_query q{};
		auto qres = Xsim::procmapQueryFd(mapsFd->fd(), static_cast<uint64_t>(address) + 1ULL, Xsim::kProcmapQueryCoveringOrNextVma, q);
		if (qres == Xsim::ProcmapQueryResult::Found && q.vma_start <= static_cast<uint64_t>(address)) {
			if (q.vma_end > static_cast<uint64_t>(address)) {
				qres = Xsim::procmapQueryFd(mapsFd->fd(), q.vma_end, Xsim::kProcmapQueryCoveringOrNextVma, q);
			} else {
				qres = Xsim::ProcmapQueryResult::NotFound;
			}
		}
		if (qres == Xsim::ProcmapQueryResult::Unsupported &&
				Xsim::procmapQuerySupported().load(std::memory_order_relaxed)) {
			invalidateProcMapsFd(mapsFd);
		}
		if (qres == Xsim::ProcmapQueryResult::Found) {
			return q.vma_start > static_cast<uint64_t>(address) ? static_cast<uintptr_t>(q.vma_start) : 0;
		}
		// A final gate mapping may only be visible in the text.
	}
	auto nextAddress = std::make_shared<uintptr_t>(0);
	Thread::runBlocking([pid = _pid, address, nextAddress] {
		scanProcessMaps(pid, [&](const char* lineStart, const char* lineEnd) {
			uintptr_t startAddress = 0;
			uintptr_t endAddress = 0;
			if (!parseMapsLineSlice(lineStart, lineEnd, startAddress, endAddress)) {
				processLog.warning() << "Encountered malformed `/proc/<pid>/maps` entry? Definitely a bug (on our part)." << processLog.endLog;
				return true;
			}
			if (startAddress <= address) {
				return true;
			}
			*nextAddress = startAddress;
			return false;
		});
	});

	return *nextAddress;
};

void DarlingServer::Process::notifyDead() {
	decltype(_threads) threads;
	dtape_spawn_port_actions_t* pendingExecPorts;
	int bsdWaitStatus = 0;
	bool hasWaitStatus = false;
	{
		std::unique_lock lock(_rwlock);
		if (_dead) {
			return;
		}

		processLog.info() << *this << ": process dying" << processLog.endLog;
		const Xsim::ProcStatExitStatus exitStat = (_pid > 0)
			? Xsim::readProcStatExitCode(_pid)
			: Xsim::ProcStatExitStatus{};
		if (_signedSpringBoardMain.valid() || _executablePath.find("SpringBoard") != std::string::npos) {
			processLog.warning() << *this << ": XSIM_SB_DYING path=" << _executablePath
				<< " state=" << exitStat.state << " exit_code=" << exitStat.exitCode << processLog.endLog;
		}
		hasWaitStatus = exitStat.valid &&
			Xsim::linuxProcExitStatusToBsdWaitStatus(exitStat.state, exitStat.exitCode, bsdWaitStatus);
		if (Xsim::frameTraceEnabled() && _executablePath.find(".appex/") != std::string::npos) {
			processLog.error() << "XSIM_APPEX_DYING pid=" << _pid << "(" << _nspid << ") birth=" << _watchBirthSequence
				<< " state=" << exitStat.state << " exit_code=" << exitStat.exitCode
				<< " bsd_signal=" << (hasWaitStatus ? (bsdWaitStatus & 0x7f) : -1)
				<< " path=" << _executablePath << processLog.endLog;
		}
		_dead = true;
		_publishSandbox();
        _productionAppleMain = false;
        _catalogMain.reset(); _adhocMain.reset(); _signedLsdMain.reset(); _signedInstalldMain.reset(); _signedSpringBoardMain.reset(); _startupBinding.reset();
        dtape_sq_signing_changed(_dtapeTask);
        _execWitness.reset();
        _execTransaction = 0;
        _execListener.reset();
		_sandboxForks.clear();
		XsimTokens::Service::get().retire(_watchBirthSequence);
		++_sandboxGeneration;
		threads = _threads;
		pendingExecPorts = _discardSpawnExecOptionsLocked();

		// clear out all kqchannels we own
		_kqchannels.clear();
	}

	clearRegisteredBackings();
	clearNamedMappings();
	releaseAllCopyArenaResources(nullptr, true);
	{
		std::lock_guard<std::mutex> fdLock(_procFdLock);
		_mapsFd.reset();
		_linuxPidFd.reset();
	}
	invalidateCachedExecUuid();

	// keep ourselves alive until the duct-taped context is done
	_selfReference = shared_from_this();

	// a dead process holds no IOSurfaces
	IOSurfaceRegistry::sharedInstance().forgetProcess(id());

	// Deliver real Darwin wait status when truthfully observed from the exiting process;
	// omit NOTE_EXITSTATUS when status was unavailable rather than inventing exit code 0.
	if (hasWaitStatus) {
		_notifyListeningKqchannels(NOTE_EXIT | NOTE_EXITSTATUS, bsdWaitStatus & NOTE_PDATAMASK);
	} else {
		_notifyListeningKqchannels(NOTE_EXIT, 0);
	}

	// notify all our threads that we're dead
	for (auto [id, maybeThread]: threads) {
		auto thread = maybeThread.lock();
		if (!thread) {
			continue;
		}
		thread->notifyDead();
	}

	// schedule the duct-taped task to be released
	// dtape_thread_release needs a microthread context, so we call it within a kernel microthread
	// also destroy the fork-wait semaphore here
	Thread::kernelAsync([self = shared_from_this(), pendingExecPorts]() {
		dtape_spawn_port_actions_destroy(pendingExecPorts);
		dtape_semaphore_t* forkWaitSemaphore;
		dtape_task_t* task;
		{
			std::unique_lock lock(self->_rwlock);
			forkWaitSemaphore = self->_dtapeForkWaitSemaphore;
			self->_clearWatchTransactions();
   dtape_watchports_release(self->_pendingSpawnWatches);
   self->_pendingSpawnWatches = nullptr;
			self->_wakeExecWaitersLocked();
			task = self->_dtapeTask;
			self->_dtapeForkWaitSemaphore = nullptr;
			{ std::lock_guard publication(self->_taskPublicationLock); self->_dtapeTask = nullptr; }
		}
		if (forkWaitSemaphore) {
			dtape_semaphore_destroy(forkWaitSemaphore);
		}

  // A dead child cannot claim a pending transfer. Release its parent's
  // retained set even if the parent never returns to the spawn wrapper.
  if (auto parent = self->_parentProcess.lock()) {
   std::unique_lock parentLock(parent->_rwlock);
   for (auto it = parent->_watchTransactions.begin(); it != parent->_watchTransactions.end();) {
    if (it->second.child.lock() == self) {
     parent->_releaseWatchTransaction(it->second);
     it = parent->_watchTransactions.erase(it);
    } else ++it;
   }
  }
		// IPC/task locks need a duct-taped kernel microthread context.
		self->releaseAllCopyArenaResources(task, true);
		dtape_task_dying(task);
		dtape_task_release(task);
	});

	processRegistry().unregisterEntry(shared_from_this());
};

void DarlingServer::Process::_dispose() {
	// The last duct-taped task to go releases us, whether it is the current one or one that exec replaced.
	if (--_dtapeTaskCount == 0) {
		_selfReference = nullptr;
	}
};

bool DarlingServer::Process::isDead() const {
	std::shared_lock lock(_rwlock);
	return _dead;
};

void DarlingServer::Process::_releaseWatchTransaction(WatchTransaction& value) {
 dtape_watchports_release(value.ports);
 if (value.parentTask) dtape_task_release(value.parentTask);
 if (value.childTask) dtape_task_release(value.childTask);
 value = {};
}
void DarlingServer::Process::_clearWatchTransactions() {
 for (auto& [token, value] : _watchTransactions) _releaseWatchTransaction(value);
 _watchTransactions.clear();
}


#include <proc_terminate_backend.h>
extern "C" int xsim_startup_audit(void*, uint32_t*, uint32_t*);
#include <poll.h>
extern "C" int xsim_terminate_task(dtape_task_t*, int, int (*)(void*, int), void*);
namespace {
int terminate_pidfd(void* context, int signal) {
    int fd = *static_cast<int*>(context);
    return Xsim::sendProcessSignal(fd, signal, signal, [](int) {});
}
}
int DarlingServer::Process::terminateRegistered(void* context, int32_t pid,
        const struct xsim_credential_subject* subject) {
    if (pid <= 0) return -22;
    auto caller = static_cast<Process*>(context);
    if (!caller || !subject) return -3;
    auto found = processRegistry().lookupEntryByNSID(pid);
    if (!found) return -3;
    auto target = *found;
    if (target.get() == caller || pid == 1) return -1;
    std::shared_lock callerLock(caller->_rwlock, std::defer_lock);
    std::shared_lock targetLock(target->_rwlock, std::defer_lock);
    std::lock(callerLock, targetLock);
    if (caller->_dead || target->_dead || caller->_pendingReplacement ||
        target->_pendingReplacement || !target->_dtapeTask || !caller->_dtapeTask)
        return -3;
    uint32_t actualPid=0, actualVersion=0;
    if (xsim_startup_audit(caller->_dtapeTask, &actualPid, &actualVersion) ||
        subject->pid != actualPid || subject->generation != actualVersion) return -3;
    auto actualThread = Thread::currentThread();
    if (!actualThread || actualThread->process().get() != caller ||
        actualThread->nsid() != subject->thread_id) return -1;
    struct xsim_credentials credentials{};
    int result = dtape_task_credential_snapshot(target->_dtapeTask, &credentials);
    if (result) return result;
    result = xsim_terminate_permission(pid, false, caller->_sandboxNone && target->_sandboxNone,
                                      &subject->subject, &credentials);
    if (result) return result;
    int lifetime = caller->_execWitness.checkLifetime();
    if (!lifetime) lifetime = target->_execWitness.checkLifetime();
    if (lifetime) return lifetime == ESRCH ? -3 : -45;
    // Opening between two checks of the retained registration lifetime cannot
    // select a recycled PID. Delivery itself uses this pidfd, never kill(pid).
    int fd = syscall(SYS_pidfd_open, target->_pid, 0);
    if (fd < 0) {
        switch (errno) {
        case ESRCH: return -3;
        case EPERM: case EACCES: return -1;
        case EMFILE: return -24;
        case ENFILE: return -23;
        case ENOMEM: return -12;
        default: return -45;
        }
    }
    lifetime = target->_execWitness.checkLifetime();
    if (lifetime) { close(fd); return lifetime == ESRCH ? -3 : -45; }
    const bool targetIsSB = target->_signedSpringBoardMain.valid() ||
        target->_executablePath.find("SpringBoard") != std::string::npos;
    std::unique_lock dirtyLock(target->_dirtyMutex);
    // It sends SIGTERM or SIGKILL; the latter has no handler.
    target->_sentSignals.add(SIGTERM);
    result = xsim_terminate_task(target->_dtapeTask,
        xsim_dirty_signal(&target->_dirtyState), terminate_pidfd, &fd);
    if (result > 0) target->_dirtyState.terminated = 1;
    close(fd);
    dirtyLock.unlock();
    callerLock.unlock(); targetLock.unlock();
    if (result > 0) target->_notifyListeningKqchannels(NOTE_SIGNAL, result);
    static Log log("proc-terminate");
    if (targetIsSB) {
        log.warning() << "XSIM_SB_TERMINATE caller=" << caller->_pid << "/" << caller->_nspid
            << " target=" << target->_pid << "/" << target->_nspid
            << " birth=" << target->_watchBirthSequence << " result=" << result << log.endLog;
    }
    log.info() << "caller " << caller->_pid << "/" << caller->_nspid
        << " target " << target->_pid << "/" << target->_nspid
        << " birth " << target->_watchBirthSequence << " result " << result;
    return result;
}
extern "C" int xsim_registered_proc_terminate(void* context, int32_t pid,
        const struct xsim_credential_subject* subject) {
    try { return DarlingServer::Process::terminateRegistered(context, pid, subject); }
    catch (const std::bad_alloc&) { return -12; }
    catch (...) { return -45; }
}

#include <process_signal_numbers.h>
int DarlingServer::Process::lifecycleRegistered(void* context, int32_t pid,
        uint32_t operation, uint64_t argument, const struct xsim_credential_subject* subject) {
    if (pid <= 0) return -22;
    if (operation != 0x100 && (operation < 1 || operation > 4)) return -45;
    if (operation == 0x100 && (argument > 31 ||
        (argument && !xsim_linux_signal(argument)))) return -22;
    auto caller = static_cast<Process*>(context);
    if (!caller || !subject) return -3;
    auto found = processRegistry().lookupEntryByNSID(pid);
    if (!found) return -3;
    auto target = *found;
    const bool self = target.get() == caller;
    std::shared_lock callerLock(caller->_rwlock, std::defer_lock);
    std::shared_lock targetLock(target->_rwlock, std::defer_lock);
    if (self) targetLock.lock();
    else std::lock(callerLock, targetLock);
    if (caller->_dead || target->_dead || caller->_pendingReplacement ||
        !target->_dtapeTask || !caller->_dtapeTask) return -3;
    // A process stays there for signals while its new program starts: until the loader checks in, its task and
    // the credentials checked below are still those it called execve() with. Nothing else applies to it then.
    if (target->_pendingReplacement && (operation != 0x100 || target->_execCredentialSet)) return -3;
    uint32_t actualPid=0, actualVersion=0;
    if (xsim_startup_audit(caller->_dtapeTask, &actualPid, &actualVersion) ||
        subject->pid != actualPid || subject->generation != actualVersion) return -3;
    auto thread = Thread::currentThread();
    if (!thread || thread->process().get() != caller || thread->nsid() != subject->thread_id) return -1;
    struct xsim_credentials credentials{};
    int result = dtape_task_credential_snapshot(target->_dtapeTask, &credentials);
    if (result) return result;
    if ((subject->subject.flags | credentials.flags) & XSIM_CRED_FORK_UNRESOLVED) return -45;
    // No MAC-policy backend exists for a sandboxed subject or target.
    if (!caller->_sandboxNone || !target->_sandboxNone) return -45;
    if (operation == 1) {
        if (!self && target->_parentProcess.lock().get() != caller &&
            subject->subject.uid[XSIM_EFFECTIVE_ID]) return -1;
    } else if (operation != 3) {
        result = xsim_terminate_permission(pid, false, true, &subject->subject, &credentials);
        if (result) return result;
    }
    int lifetime = caller->_execWitness.checkLifetime();
    if (!lifetime) lifetime = target->_execWitness.checkLifetime();
    if (lifetime) return lifetime == ESRCH ? -3 : -45;
    std::unique_lock dirtyLock(target->_dirtyMutex);
    auto candidate = target->_dirtyState;
    int signal = 0;
    if (operation == 0x100) signal = argument;
    else {
        result = xsim_dirty_control(&candidate, operation, (uint32_t)argument, self, &signal);
        if (result < 0) return result;
    }
    // Signal zero still probes the Linux permission/lifetime backend.
    if (signal || operation == 0x100) {
        std::shared_ptr<FD> pidfd = target->cachedLinuxPidFd();
        int rawFd = -1;
        if (!pidfd) {
            rawFd = static_cast<int>(::syscall(SYS_pidfd_open, target->_pid, 0));
            if (rawFd < 0) return Xsim::signalErrno(errno);
        }
        int fd = pidfd ? pidfd->fd() : rawFd;
        lifetime = target->_execWitness.checkLifetime();
        if (lifetime) {
            if (rawFd >= 0) ::close(rawFd);
            return lifetime == ESRCH ? -3 : -45;
        }
        target->_sentSignals.add(signal);
        const int sent = Xsim::sendProcessSignal(fd, signal,
            xsim_linux_signal(signal), [](int) {});
        if (rawFd >= 0) ::close(rawFd);
        if (sent) {
            target->_sentSignals.take(signal);
            return sent;
        }
    }
    if (operation != 0x100) target->_dirtyState = candidate;
    const bool targetIsSB = target->_signedSpringBoardMain.valid() ||
        target->_executablePath.find("SpringBoard") != std::string::npos;
    dirtyLock.unlock();
    if (callerLock.owns_lock()) callerLock.unlock();
    targetLock.unlock();
    // Publish before returning to userspace, outside process locks (kqchan's
    // lock order forbids notification while holding _rwlock).
    if (signal) target->_notifyListeningKqchannels(NOTE_SIGNAL, signal);
    static Log log("proc-lifecycle");
    if (targetIsSB && signal != 0) {
        log.warning() << "XSIM_SB_LIFECYCLE caller=" << actualPid << " target=" << pid
            << " op=" << operation << " arg=" << argument
            << " signal=" << signal << " result=" << result << log.endLog;
    }
    if (log.isEnabled(Log::Type::Debug)) {
        log.debug() << "caller " << actualPid << " target " << pid << " operation " << operation
            << " argument " << argument << " flags " << candidate.flags
            << " self_dirty " << candidate.self_dirty << " shutdown_dirty " << candidate.shutdown_dirty
            << " terminating " << candidate.terminated << " signal " << signal << " result " << result
            << log.endLog;
    }
    return result;
}
extern "C" int xsim_registered_proc_lifecycle(void* context, int32_t pid,
        uint32_t operation, uint64_t argument, const struct xsim_credential_subject* subject) {
    try { return DarlingServer::Process::lifecycleRegistered(context, pid, operation, argument, subject); }
    catch (const std::bad_alloc&) { return -12; }
    catch (...) { return -45; }
}

extern "C" int xsim_registered_executable_header(void*,int32_t,uint64_t*);
int DarlingServer::Process::platformInfo(uint32_t& value) {
    Xsim::StartupIdentity identity;
    {
        std::unique_lock lock(_rwlock);
        if (_dead) return -3;
        if (_execTransaction) _resolveExecLocked();
        if (_replacementInProgress || _execTransaction || _pendingReplacement) return -45;
        identity=_startupIdentityLocked();
        if (!_startupBinding.validateCurrent(identity,startupLoader))
            return _startupBinding.platform(value) ? -45 : 0;
    }
    // The clean build has no pinned startup loader. Use the same unique,
    // file-backed MH_EXECUTE discovery as PROC_PIDUNIQIDENTIFIERINFO.
    uint64_t address=0, again=0;
    if(xsim_registered_executable_header(this,nsid(),&address))return -45;
    uint32_t header[8]{};
    if(!readMemory(address,header,sizeof(header)) || header[5]>1048576)return -45;
    std::vector<unsigned char> bytes(32+header[5]), verify(bytes.size());
    if(!readMemory(address,bytes.data(),bytes.size()) || !Xsim::mainPlatform(bytes,value))return -45;
    if(xsim_registered_executable_header(this,nsid(),&again) || again!=address ||
       !readMemory(address,verify.data(),verify.size()) || verify!=bytes)return -45;
    std::unique_lock lock(_rwlock);
    if(_dead)return -3;
    if(_execTransaction) _resolveExecLocked();
    return !_replacementInProgress && !_execTransaction && !_pendingReplacement &&
        identity==_startupIdentityLocked() ? 0 : -45;
}

int DarlingServer::Process::verifyExtendedId(uint32_t flags, uint64_t extId, bool tryLock) {
    if ((flags & ~0x3u) != 0 || (flags & 0x3u) == 0x3u) {
        return -22;
    }
    std::shared_lock<std::shared_mutex> lock(_rwlock, std::defer_lock);
    if (tryLock) {
        if (!lock.try_lock()) {
            return -11;
        }
    } else {
        lock.lock();
    }
    if (_dead || _pendingReplacement || !_dtapeTask) {
        return -3;
    }
    if (flags & 0x1u) {
        auto id = _startupIdentityLocked();
        if (id.auditPid == 0 || id.auditVersion == 0 ||
            static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(id.auditVersion))) != extId) {
            return -3;
        }
    }
    if (flags & 0x2u) {
        uint64_t uid = static_cast<uint64_t>(_eid);
        if (uid == 0 || uid != extId) {
            return -3;
        }
    }
    return 0;
}
