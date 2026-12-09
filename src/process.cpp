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
#include <darlingserver/call.hpp>
#include <darlingserver/registry.hpp>
#include <sys/syscall.h>
#include <unistd.h>
#include <sys/uio.h>
#include <darlingserver/logging.hpp>

#include <fstream>
#include <cstdlib>
#include <string_view>
#include <cstdio>
#include <algorithm>

#include <sys/mman.h>

extern int xsim_linux_initial_credentials(pid_t, struct xsim_credentials*);

static DarlingServer::Log processLog("process");
std::atomic<uint64_t> DarlingServer::Process::_watchBirthCounter{0};

DarlingServer::Process::Process(ID id, NSID nsid, Architecture architecture, int pipe):
	_pid(id),
	_nspid(nsid),
	_architecture(architecture)
{
	int pidfd = (pipe >= 0) ? pipe : syscall(SYS_pidfd_open, _pid, 0);
	if (pidfd < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to open pidfd for process");
	}

	_pidfd = std::make_shared<FD>(pidfd);
    // _pidfd can be a lifetime pipe. This separately owns a real Linux pidfd.
    if (int error = _execWitness.initialize(id))
        throw std::system_error(error, std::generic_category(), "Cannot retain actual process lifetime");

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

	if (parentProcess) {
		std::shared_lock parentLock(parentProcess->_rwlock);

		// inherit vchroot from parent process
		_vchrootDescriptor = parentProcess->_vchrootDescriptor;
		_cachedVchrootPath = parentProcess->_cachedVchrootPath;
	}

	struct xsim_credentials initialCredentials{};
	if (!parentProcess && xsim_linux_initial_credentials(_pid, &initialCredentials)) {
		throw std::runtime_error("Cannot read initial Linux process credentials");
	}

	// NOTE: see thread.cpp for why it's okay to use `this` here
	_dtapeTask = dtape_task_create(parentProcess ? parentProcess->_dtapeTask : nullptr, _nspid, this, static_cast<dserver_rpc_architecture_t>(_architecture));
	if (!parentProcess) dtape_task_initialize_credentials(_dtapeTask, &initialCredentials);
	_dtapeForkWaitSemaphore = dtape_semaphore_create(_dtapeTask, 0);
	_initializeSandboxRoot();

	processLog.info() << "New process created with ID " << _pid << " and NSID " << _nspid;
};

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
	_dtapeTask = dtape_task_create(nullptr, _nspid, this, static_cast<dserver_rpc_architecture_t>(_architecture));
};

DarlingServer::Process::~Process() {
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
	std::unique_lock lock(_rwlock);
	_vchrootDescriptor = directoryDescriptor;

	char* tmp = new char[4096];

	auto fdPath = "/proc/self/fd/" + std::to_string(_vchrootDescriptor->fd());
	auto len = readlink(fdPath.c_str(), tmp, 4095);

	if (len < 0) {
		throw std::system_error(errno, std::generic_category(), "readlink");
	}

	tmp[len] = '\0';

	_cachedVchrootPath = std::string(tmp);
	delete[] tmp;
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

bool DarlingServer::Process::_readOrWriteMemory(bool isWrite, uintptr_t remoteAddress, void* localBuffer, size_t length, int* errorCode, bool alreadyLocked, bool quiet) const {
	struct iovec local;
	struct iovec remote;
	const auto func = isWrite ? process_vm_writev : process_vm_readv;
	static DarlingServer::Log processMemoryAccessLog("procmem");

	if (alreadyLocked ? _dead : isDead()) {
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

	if (isWrite) { _catalogMain.invalidate(remoteAddress,length); _adhocMain.invalidate(remoteAddress,length); _signedInstalldMain.invalidate(remoteAddress,length); _signedSpringBoardMain.invalidate(remoteAddress,length); }
	if (isWrite && _signedLsdMain.invalidate(remoteAddress,length))
        processLog.info() << "XSIM_LSD_INVALIDATE pid=" << id() << " reason=server-process-vm-writev address="
            << remoteAddress << " length=" << length << processLog.endLog;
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
#ifdef XSIM_MAIN_VERDICT_HEADER
#include XSIM_MAIN_VERDICT_HEADER
#else
namespace Xsim { inline const ApprovedMainVerdict approvedStartupMain{}; inline const ApplePlatformProof approvedStartupPlatformProof{}; }
#endif
#ifndef XSIM_STARTUP_LOADER_SHA256
#define XSIM_STARTUP_LOADER_SHA256 ""
#endif
extern "C" int xsim_startup_audit(void*, uint32_t*, uint32_t*);
namespace {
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
    std::unique_lock lock(_rwlock);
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
    if (_dead) error = ESRCH;
    else if (!callerMain || _replacementInProgress || _execTransaction || !_mainCheckinSeen) error = EPERM;
    if (error) _startupBinding.cancelPending();
    else {
        // consume adopts immediately and owns this FD on every return path.
        owned.value = -1;
        error = _startupBinding.consume(fd, _startupIdentityLocked(), startupLoader, offset, size, header,
            [&](int actualFD, pid_t actualPID, uint64_t actualOffset, uint64_t actualSize, uintptr_t actualHeader) {
                _catalogMain.bind(actualFD,actualPID,actualOffset,actualSize,actualHeader,_startupIdentityLocked());
                const auto* catalogRec = _catalogMain.current(_startupIdentityLocked(),Xsim::SignatureCatalog::get().generation);
                bool adhocValid = false;
                if (!catalogRec) {
                    adhocValid = _adhocMain.bind(actualFD,actualPID,actualOffset,actualSize,actualHeader,_startupIdentityLocked());
                } else {
                    _adhocMain.reset();
                }
                processLog.debug() << "XSIM_CATALOG_BIND pid=" << actualPID << " nspid=" << _nspid
                    << " epoch=" << _startupEpoch << " valid=" << bool(catalogRec)
                    << " adhoc_valid=" << adhocValid << processLog.endLog;
                joined = Xsim::inspectMainImage(actualFD, actualPID, actualOffset, actualSize, actualHeader,
                    Xsim::approvedStartupMain);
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
    }
    if (error) { _catalogMain.reset(); _adhocMain.reset(); _signedLsdMain.reset(); _signedInstalldMain.reset(); _signedSpringBoardMain.reset(); }
    uint32_t proposed = 0;
    _productionAppleMain = !error && joined.verdictMatched &&
        Xsim::productionApplePlatformStatus(Xsim::approvedStartupPlatformProof, true, proposed);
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
        << " verdict_sha=" << Xsim::approvedStartupMain.verdictHash
        << " policy_sha=" << Xsim::approvedStartupMain.policyHash
        << " validator_sha=" << Xsim::approvedStartupMain.validatorHash
        << " status_authority=0" << processLog.endLog;
    return -error;
}


int DarlingServer::Process::codeSigningStatus(std::shared_ptr<Process> caller, int32_t pid,
        uint32_t operation, uint64_t output, uint64_t usersize, uint64_t audit, bool withAudit) {
    auto perform = [&]() -> int {
    processLog.info() << "XSIM_CSOPS_REQUEST caller=" << (caller ? caller->id() : -1)
        << " target=" << pid << " op=" << operation << " output=" << output << " usersize=" << usersize
        << " audit=" << audit << " with_audit=" << withAudit << processLog.endLog;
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
        caller->_catalogMain.prepareWritable(caller->id(),output,usersize);
        caller->_adhocMain.prepareWritable(caller->id(),output,usersize);
        caller->_signedInstalldMain.prepareWritable(caller->id(),output,usersize);
        caller->_signedSpringBoardMain.prepareWritable(caller->id(),output,usersize);
        if (caller->_signedLsdMain.prepareWritable(caller->id(),output,usersize))
            processLog.info() << "XSIM_LSD_INVALIDATE pid=" << caller->id() << " reason=prepare-writable address="
                << output << " length=" << usersize << processLog.endLog;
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
    {
        std::unique_lock targetLock(target->_rwlock,std::defer_lock);
        std::unique_lock callerLock(caller->_rwlock,std::defer_lock);
        if(target==caller) targetLock.lock(); else std::lock(targetLock,callerLock);
        if(!caller->_dead && caller->_execTransaction) caller->_resolveExecLocked();
        if(target!=caller && !target->_dead && target->_execTransaction) target->_resolveExecLocked();
        std::lock_guard signingLock(target->_catalogMain.mutex());
        auto current=target->_startupIdentityLocked();
        if(target->_catalogMain.publish(current) && !target->_signedLsdMain.valid() &&
            !target->_signedInstalldMain.valid() && !target->_signedSpringBoardMain.valid()) {
            if(caller->_dead||target->_dead) return -3;
            if(caller->_replacementInProgress||caller->_execTransaction||caller->_pendingReplacement||
                target->_replacementInProgress||target->_execTransaction||target->_pendingReplacement||
                caller->_startupBinding.validateCurrent(caller->_startupIdentityLocked(),startupLoader)||
                target->_startupBinding.validateCurrent(current,startupLoader)) return -45;
            uint32_t token[8]{};
            if(withAudit) {
                if(!caller->_readOrWriteMemory(false,audit,token,sizeof(token),nullptr,true)) return -14;
                if(token[5]!=current.auditPid||token[7]!=current.auditVersion) return -3;
            }
            auto r=target->_catalogMain.current(current,Xsim::SignatureCatalog::get().generation);
            std::vector<unsigned char> bytes; int result=0;
            const char* entSource = "absent";
            if(operation==1) {if(target!=caller)return -45;target->_catalogMain.invalidate();}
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
    }
    {
        std::unique_lock targetLock(target->_rwlock,std::defer_lock);
        std::unique_lock callerLock(caller->_rwlock,std::defer_lock);
        if(target==caller) targetLock.lock(); else std::lock(targetLock,callerLock);
        if(!caller->_dead && caller->_execTransaction) caller->_resolveExecLocked();
        if(target!=caller && !target->_dead && target->_execTransaction) target->_resolveExecLocked();
        std::lock_guard adhocLock(target->_adhocMain.mutex());
        auto current=target->_startupIdentityLocked();
        const Xsim::AdhocRecord* adhoc = target->_adhocMain.current(current);
        if(adhoc && !target->_catalogMain.current(current,Xsim::SignatureCatalog::get().generation) &&
            !target->_signedLsdMain.valid() && !target->_signedInstalldMain.valid() &&
            !target->_signedSpringBoardMain.valid()) {
            if(caller->_dead||target->_dead) return -3;
            if(caller->_replacementInProgress||caller->_execTransaction||caller->_pendingReplacement||
                target->_replacementInProgress||target->_execTransaction||target->_pendingReplacement||
                caller->_startupBinding.validateCurrent(caller->_startupIdentityLocked(),startupLoader)||
                target->_startupBinding.validateCurrent(current,startupLoader)) return -45;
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
    }
    Xsim::StartupIdentity callerIdentity{};
    uint32_t token[8]{};
    {
        std::unique_lock lock(caller->_rwlock);
        if (caller->_dead) return -3;
        if (caller->_execTransaction) caller->_resolveExecLocked();
        callerIdentity = caller->_startupIdentityLocked();
        int currentError = caller->_startupBinding.validateCurrent(callerIdentity, startupLoader);
        processLog.info() << "XSIM_CSOPS_CALLER pid=" << caller->id() << " bound=" << caller->_startupBinding.bound()
            << " current_error=" << currentError << " bind_stage=" << caller->_startupBinding.stage() << processLog.endLog;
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
            target->_catalogMain.invalidate(); target->_adhocMain.invalidate(); target->_signedLsdMain.invalidate(); target->_signedInstalldMain.invalidate(); target->_signedSpringBoardMain.invalidate(); return 0;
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

int DarlingServer::Process::notifyCheckin(Architecture architecture, bool mainThread) {
	std::unique_lock lock(_rwlock);
	if (_dead) {
		return -ESRCH;
	}

    // Exact static loader Checkin precedes every next main mapping. Retire
    // historical policy before duplicate dedup, including raw same-loader exec.
    if (mainThread && _mainCheckinSeen) {
        _productionAppleMain = false;
        _catalogMain.reset(); _adhocMain.reset(); _signedLsdMain.reset(); _signedInstalldMain.reset(); _signedSpringBoardMain.reset(); _startupBinding.reset();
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
		_threads[mainThread->nsid()] = mainThread;

		// update the process architecture
		_architecture = architecture;

		_clearWatchTransactions();

		// replace the old task with a new task that inherits from it
		auto oldTask = _dtapeTask;
		auto newTask = dtape_task_create(oldTask, _nspid, this, static_cast<dserver_rpc_architecture_t>(_architecture));
		_dtapeTask = newTask;
		Thread::refreshCurrentDtapeCache();
		if (_execCredentialSet) dtape_task_exec_credentials(newTask, &_execCredential);
		_execCredentialSet = false;

		// now replace the main thread's duct-taped thread with a new one
		auto oldThread = mainThread->_dtapeThread;
		auto newThread = dtape_thread_create(_dtapeTask, mainThread->_nstid, mainThread.get());
		mainThread->_dtapeThread = newThread;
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

		// destroy the main thread's old S2C semaphores
		dtape_semaphore_destroy(mainThread->_s2cPerformSempahore);
		mainThread->_s2cPerformSempahore = nullptr;
		dtape_semaphore_destroy(mainThread->_s2cReplySempahore);
		mainThread->_s2cReplySempahore = nullptr;
		dtape_semaphore_destroy(mainThread->_s2cInterruptEnterSemaphore);
		mainThread->_s2cInterruptEnterSemaphore = nullptr;
		dtape_semaphore_destroy(mainThread->_s2cInterruptExitSemaphore);
		mainThread->_s2cInterruptExitSemaphore = nullptr;

		// destroy the fork-wait semaphore
		dtape_semaphore_destroy(_dtapeForkWaitSemaphore);
		_dtapeForkWaitSemaphore = nullptr;

		// release the main thread's old duct-taped thread
		dtape_thread_release(oldThread);

		// release the old task
		dtape_task_release(oldTask);

		// create a new fork-wait semaphore for the new task
		_dtapeForkWaitSemaphore = dtape_semaphore_create(_dtapeTask, 0);

		// create new S2C semaphores for the main thread
		mainThread->_s2cPerformSempahore = dtape_semaphore_create(_dtapeTask, 1);
		mainThread->_s2cReplySempahore = dtape_semaphore_create(_dtapeTask, 0);
		mainThread->_s2cInterruptEnterSemaphore = dtape_semaphore_create(_dtapeTask, 0);
		mainThread->_s2cInterruptExitSemaphore = dtape_semaphore_create(_dtapeTask, 0);
	} else {
		// fork case

		if (architecture != _architecture) {
			throw std::runtime_error("Impossible: parent process architecture != child process architecture on fork");
		}
	}

    if (didExec) {
        _execWitness.finish(_execTransaction);
        _execTransaction = 0;
        _execListener.reset();
        _execFailureSeen = false;
        _replacementInProgress = false;
        _execCheckinBlocked = false;
    }
	if (mainThread) {
		_mainCheckinSeen = true;
		_openStartupLocked(didExec);
	}
	_pendingReplacement = false;
	_wakeExecWaitersLocked();

	lock.unlock();

	if (didExec) {
		// notify listeners that we have exec'd (i.e. been replaced)
		_notifyListeningKqchannels(NOTE_EXEC, 0);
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

void DarlingServer::Process::_markExecReplacement() {
    if (_pendingReplacement) return;
    _pendingReplacement = true;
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
        if (_execDarling) _markExecReplacement();
    } else if (_execFailureSeen && observed.state == Xsim::ExecWitness::State::OldMmActive && !observed.error) {
        // OldMmActive includes a genuine exec with a separate CLONE_VM retainer.
        // Keep the actual task/version; never infer target-mm equality or trust.
        _execWitness.finish(_execTransaction);
        _execTransaction = 0;
        _execListener.reset();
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
        const struct xsim_credentials* execCredential) {
    std::unique_lock lock(_rwlock);
    if (_dead) return -ESRCH;
    if (_replacementInProgress) return -EBUSY;
    // A failed exec can return to its caller before the HangUp callback runs.
    // Drain its available failure byte before admitting a subsequent Checkout.
    if (_execTransaction) _resolveExecLocked();
    if (_execTransaction || _pendingReplacement) return -EBUSY;
    uintptr_t address = 0;
    int error = _execWitness.executableAddress(address);
    if (!error) error = _execWitness.prepare(address, transaction);
    if (error) return -error;
    // A prepared replacement has not executed. STATUS refuses while the
    // transaction is unresolved; a proven failure preserves this old record.
    _execTransaction = transaction;
    _execDarling = darling;
    _execCredentialSet = execCredential != nullptr;
    if (execCredential) _execCredential = *execCredential;
    _execListener = std::move(listener);
    _execFailureSeen = false;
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

void DarlingServer::Process::registerListeningKqchan(std::shared_ptr<Kqchan::Process> kqchan) {
	std::unique_lock lock(_rwlock);
	uintptr_t id = static_cast<std::shared_ptr<Kqchan>>(kqchan)->_idForProcess();
	_listeningKqchannels[id] = kqchan;
};

void DarlingServer::Process::unregisterListeningKqchan(uintptr_t kqchanID) {
	std::unique_lock lock(_rwlock);
	_listeningKqchannels.erase(kqchanID);
};

void DarlingServer::Process::_notifyListeningKqchannels(uint32_t event, int64_t data) {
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

	MemoryInfo info;
	std::ifstream file("/proc/" + std::to_string(_pid) + "/statm");

	file >> info.virtualSize >> info.residentSize;

	info.virtualSize *= sysconf(_SC_PAGESIZE);
	info.residentSize *= sysconf(_SC_PAGESIZE);

	// CHECKME: can different processes have different page sizes on Linux?
	info.pageSize = sysconf(_SC_PAGESIZE);

	// TODO
	info.regionCount = 0;

	return info;
};

static bool parseMapsLine(const std::string& line, uintptr_t& startAddress, uintptr_t& endAddress, std::string_view* permsOut, uint64_t* mapOffsetOut, uint32_t* devMajorOut = nullptr, uint32_t* devMinorOut = nullptr, uint64_t* inodeOut = nullptr) {
	const char* p = line.c_str();
	char* endPtr = nullptr;

	unsigned long long start = std::strtoull(p, &endPtr, 16);
	if (endPtr == p || *endPtr != '-') {
		return false;
	}
	p = endPtr + 1;
	unsigned long long end = std::strtoull(p, &endPtr, 16);
	if (endPtr == p) {
		return false;
	}

	startAddress = static_cast<uintptr_t>(start);
	endAddress = static_cast<uintptr_t>(end);

	if (!permsOut && !mapOffsetOut && !devMajorOut && !devMinorOut && !inodeOut) {
		return true;
	}

	p = endPtr;
	if (*p != ' ' && *p != '\t') {
		return false;
	}
	while (*p == ' ' || *p == '\t') {
		++p;
	}

	const char* permsStart = p;
	while (*p == 'r' || *p == 'w' || *p == 'x' || *p == 'p' || *p == 's' || *p == '-') {
		++p;
	}
	if (p == permsStart) {
		return false;
	}
	if (permsOut) {
		*permsOut = std::string_view(permsStart, static_cast<size_t>(p - permsStart));
	}

	if (*p != ' ' && *p != '\t') {
		return false;
	}
	while (*p == ' ' || *p == '\t') {
		++p;
	}

	unsigned long long offset = std::strtoull(p, &endPtr, 16);
	if (endPtr == p) {
		return false;
	}
	if (mapOffsetOut) {
		*mapOffsetOut = static_cast<uint64_t>(offset);
	}

	if (!devMajorOut && !devMinorOut && !inodeOut) {
		return true;
	}

	p = endPtr;
	if (*p != ' ' && *p != '\t') {
		return false;
	}
	while (*p == ' ' || *p == '\t') {
		++p;
	}
	unsigned long long devMajor = std::strtoull(p, &endPtr, 16);
	if (endPtr == p || *endPtr != ':') {
		return false;
	}
	p = endPtr + 1;
	unsigned long long devMinor = std::strtoull(p, &endPtr, 16);
	if (endPtr == p) {
		return false;
	}

	p = endPtr;
	if (*p != ' ' && *p != '\t') {
		return false;
	}
	while (*p == ' ' || *p == '\t') {
		++p;
	}
	unsigned long long inode = std::strtoull(p, &endPtr, 10);
	if (endPtr == p) {
		return false;
	}

	if (devMajorOut) {
		*devMajorOut = static_cast<uint32_t>(devMajor);
	}
	if (devMinorOut) {
		*devMinorOut = static_cast<uint32_t>(devMinor);
	}
	if (inodeOut) {
		*inodeOut = static_cast<uint64_t>(inode);
	}
	return true;
}

DarlingServer::Process::MemoryRegionInfo DarlingServer::Process::memoryRegionInfo(uintptr_t address) const {
	if (isDead()) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call memoryRegionInfo");
	}

	MemoryRegionInfo info;
	std::ifstream file("/proc/" + std::to_string(_pid) + "/maps");
	std::string line;

	uintptr_t endAddress;

	while (std::getline(file, line)) {
		std::string_view perms;

		if (!parseMapsLine(line, info.startAddress, endAddress, &perms, &info.mapOffset, &info.devMajor, &info.devMinor, &info.inode)) {
			processLog.warning() << "Encountered malformed `/proc/<pid>/maps` entry? Definitely a bug (on our part)." << processLog.endLog;
			continue;
		}

		if (info.startAddress > address) {
			break;
		}

		if (endAddress <= address) {
			continue;
		}

		info.pageCount = (endAddress - info.startAddress) / sysconf(_SC_PAGESIZE);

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

		return info;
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

std::shared_ptr<DarlingServer::Thread> DarlingServer::Process::_pickS2CThread(void) const {
	if (isDead()) {
		return nullptr;
	}

	// Checkout relinquishes the old RPC socket, including on exec. A retained
	// Thread object is not evidence that a client can still receive an S2C call.
	auto eligible = [](const std::shared_ptr<Thread>& thread) {
		if (!thread) return false;
		std::shared_lock lock(thread->_rwlock);
		return !thread->_dead && !thread->_terminating &&
			(!thread->_activeCall || thread->_activeCall->number() != Call::Number::Checkout) &&
			(!thread->_pendingCall || thread->_pendingCall->number() != Call::Number::Checkout);
	};

	auto current = Thread::currentThread();
	if (currentProcess().get() == this && eligible(current)) {
		return current;
	}

	// A kernel microthread receiving for a client thread (kqchan read) impersonates it.
	// That thread is the receiver of the message being copied out, and XNU copies
	// out-of-line memory into the receiver's own map from the receiving thread. Prefer
	// it over an arbitrary sibling, which may itself be impersonated and deferred by
	// another receive.
	if (current) {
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

void DarlingServer::Process::setExecutablePath(std::string path) {
	std::unique_lock lock(_rwlock);
	_executablePath = std::move(path);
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

	std::ifstream file("/proc/" + std::to_string(_pid) + "/maps");
	std::string line;

	while (std::getline(file, line)) {
		uintptr_t startAddress = 0;
		uintptr_t endAddress = 0;

		if (!parseMapsLine(line, startAddress, endAddress, nullptr, nullptr)) {
			processLog.warning() << "Encountered malformed `/proc/<pid>/maps` entry? Definitely a bug (on our part)." << processLog.endLog;
			continue;
		}

		if (startAddress <= address) {
			continue;
		}

		// /proc/<pid>/maps is sorted in ascending order, so as soon as we find a line with a starting address greater than `address`, that's the next region

		return startAddress;
	}

	return 0;
};

void DarlingServer::Process::notifyDead() {
	decltype(_threads) threads;
	{
		std::unique_lock lock(_rwlock);
		if (_dead) {
			return;
		}

		processLog.info() << *this << ": process dying" << processLog.endLog;
		_dead = true;
        _productionAppleMain = false;
        _catalogMain.reset(); _adhocMain.reset(); _signedLsdMain.reset(); _signedInstalldMain.reset(); _signedSpringBoardMain.reset(); _startupBinding.reset();
        _execWitness.reset();
        _execTransaction = 0;
        _execListener.reset();
		_sandboxForks.clear();
		XsimTokens::Service::get().retire(_watchBirthSequence);
		++_sandboxGeneration;
		threads = _threads;

		// clear out all kqchannels we own
		_kqchannels.clear();
	}

	// keep ourselves alive until the duct-taped context is done
	_selfReference = shared_from_this();

	// TODO: get exit status
	_notifyListeningKqchannels(NOTE_EXIT, 0);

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
	Thread::kernelAsync([self = shared_from_this()]() {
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
			self->_dtapeTask = nullptr;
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
		dtape_task_dying(task);
		dtape_task_release(task);
	});

	processRegistry().unregisterEntry(shared_from_this());
};

void DarlingServer::Process::_dispose() {
	_selfReference = nullptr;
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
    std::unique_lock dirtyLock(target->_dirtyMutex);
    result = xsim_terminate_task(target->_dtapeTask,
        xsim_dirty_signal(&target->_dirtyState), terminate_pidfd, &fd);
    if (result > 0) target->_dirtyState.terminated = 1;
    close(fd);
    dirtyLock.unlock();
    callerLock.unlock(); targetLock.unlock();
    if (result > 0) target->_notifyListeningKqchannels(NOTE_SIGNAL, result);
    static Log log("proc-terminate");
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
        target->_pendingReplacement || !target->_dtapeTask || !caller->_dtapeTask) return -3;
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
        int fd = syscall(SYS_pidfd_open, target->_pid, 0);
        if (fd < 0) return Xsim::signalErrno(errno);
        lifetime = target->_execWitness.checkLifetime();
        if (lifetime) { close(fd); return lifetime == ESRCH ? -3 : -45; }
        const int sent = Xsim::sendProcessSignal(fd, signal,
            xsim_linux_signal(signal), [](int) {});
        close(fd);
        if (sent) return sent;
    }
    if (operation != 0x100) target->_dirtyState = candidate;
    dirtyLock.unlock();
    if (callerLock.owns_lock()) callerLock.unlock();
    targetLock.unlock();
    // Publish before returning to userspace, outside process locks (kqchan's
    // lock order forbids notification while holding _rwlock).
    if (signal) target->_notifyListeningKqchannels(NOTE_SIGNAL, signal);
    static Log log("proc-lifecycle");
    log.info() << "caller " << actualPid << " target " << pid << " operation " << operation
        << " argument " << argument << " flags " << candidate.flags
        << " self_dirty " << candidate.self_dirty << " shutdown_dirty " << candidate.shutdown_dirty
        << " terminating " << candidate.terminated << " signal " << signal << " result " << result;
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
