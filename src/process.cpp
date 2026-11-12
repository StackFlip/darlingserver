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
#include <regex>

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

	local.iov_base = localBuffer;
	local.iov_len = length;

	remote.iov_base = (void*)remoteAddress;
	remote.iov_len = length;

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

int DarlingServer::Process::notifyCheckin(Architecture architecture, bool mainThread) {
	std::unique_lock lock(_rwlock);
	if (_dead) {
		return -ESRCH;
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
		if (_execCredentialSet) dtape_task_exec_credentials(newTask, &_execCredential);
		_execCredentialSet = false;

		// now replace the main thread's duct-taped thread with a new one
		auto oldThread = mainThread->_dtapeThread;
		auto newThread = dtape_thread_create(_dtapeTask, mainThread->_nstid, mainThread.get());
		mainThread->_dtapeThread = newThread;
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
    }
	_pendingReplacement = false;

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
        if (_execDarling) _markExecReplacement();
    } else if (_execFailureSeen && observed.state == Xsim::ExecWitness::State::OldMmActive && !observed.error) {
        // OldMmActive includes a genuine exec with a separate CLONE_VM retainer.
        // Keep the actual task/version; never infer target-mm equality or trust.
        _execWitness.finish(_execTransaction);
        _execTransaction = 0;
        _execListener.reset();
        _execCheckinBlocked = true;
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

bool DarlingServer::Process::waitForChildAfterFork() {
	// An interrupted wait did not consume a child-arrival notification.
	return dtape_semaphore_down_simple(_dtapeForkWaitSemaphore);
};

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

static const std::regex memoryRegionEntryRegex("([0-9a-fA-F]+)\\-([0-9a-fA-F]+)\\s+((?:r|w|x|p|s|\\-)+)\\s+([0-9a-fA-F]+)");

DarlingServer::Process::MemoryRegionInfo DarlingServer::Process::memoryRegionInfo(uintptr_t address) const {
	if (isDead()) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call memoryRegionInfo");
	}

	MemoryRegionInfo info;
	std::ifstream file("/proc/" + std::to_string(_pid) + "/maps");
	std::string line;

	uintptr_t endAddress;

	while (std::getline(file, line)) {
		std::smatch match;

		if (!std::regex_search(line, match, memoryRegionEntryRegex)) {
			processLog.warning() << "Encountered malformed `/proc/<pid>/maps` entry? Definitely a bug (on our part)." << processLog.endLog;
			continue;
		}

		info.startAddress = std::stoul(match[1].str(), nullptr, 16);
		endAddress = std::stoul(match[2].str(), nullptr, 16);

		if (endAddress <= address || info.startAddress > address) {
			continue;
		}

		info.pageCount = (endAddress - info.startAddress) / sysconf(_SC_PAGESIZE);

		info.mapOffset = std::stoul(match[4].str(), nullptr, 16);

		auto perms = match[3].str();

		info.protection = 0;

		if (perms.find('r') != std::string::npos) {
			info.protection |= PROT_READ;
		}
		if (perms.find('w') != std::string::npos) {
			info.protection |= PROT_WRITE;
		}
		if (perms.find('x') != std::string::npos) {
			info.protection |= PROT_EXEC;
		}

		info.shared = perms.find('s') != std::string::npos;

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

static const std::regex memoryRegionEntryAddressRegex("([0-9a-fA-F]+)\\-([0-9a-fA-F]+)");

uintptr_t DarlingServer::Process::getNextRegion(uintptr_t address) const {
	if (isDead()) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call getNextRegion");
	}

	std::ifstream file("/proc/" + std::to_string(_pid) + "/maps");
	std::string line;

	while (std::getline(file, line)) {
		std::smatch match;

		if (!std::regex_search(line, match, memoryRegionEntryAddressRegex)) {
			processLog.warning() << "Encountered malformed `/proc/<pid>/maps` entry? Definitely a bug (on our part)." << processLog.endLog;
			continue;
		}

		auto startAddress = std::stoul(match[1].str(), nullptr, 16);
		auto endAddress = std::stoul(match[2].str(), nullptr, 16);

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
        _execWitness.reset();
        _execTransaction = 0;
        _execListener.reset();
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

