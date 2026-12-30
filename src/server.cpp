#include <darlingserver/warning-rate.hpp>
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

#include <cstdint>
#include <darlingserver/server.hpp>
#include <sys/socket.h>
#include <stdexcept>
#include <errno.h>
#include <cstring>
#include <unistd.h>
#include <sys/un.h>
#include <sys/epoll.h>
#include <fcntl.h>
#include <system_error>
#include <thread>
#include <array>
#include <darlingserver/registry.hpp>
#include <sys/eventfd.h>
#include <sstream>
#include <darlingserver/duct-tape.h>
#include <sys/timerfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <linux/futex.h>

#include <darlingserver/logging.hpp>
#include <fstream>
#include <sstream>
#include <string>

#include "remap_linux.hpp"
#include "region_backing.hpp"

static DarlingServer::Server* sharedInstancePointer = nullptr;
static DarlingServer::Log serverLog("server");

struct DTapeHooks {
	static void dtape_hook_thread_suspend(void* thread_context, dtape_thread_continuation_callback_f continuationCallback, void* continuationContext, libsimple_lock_t* unlockMe) {
		if (auto thread = DarlingServer::Thread::currentThread()) {
			if (auto fakeThread = thread->impersonatingThread()) {
				if (thread_context == fakeThread.get()) {
					return dtape_hook_thread_suspend(thread.get(), continuationCallback, continuationContext, unlockMe);
				}
			}
		}
		if (continuationCallback) {
			static_cast<DarlingServer::Thread*>(thread_context)->suspend([=]() {
				continuationCallback(continuationContext);
			}, unlockMe);
		} else {
			static_cast<DarlingServer::Thread*>(thread_context)->suspend(nullptr, unlockMe);
		}
	};

	static void dtape_hook_thread_resume(void* thread_context) {
		static_cast<DarlingServer::Thread*>(thread_context)->resume();
	};

	static dtape_task_t* dtape_hook_current_task(void) {
		return DarlingServer::Thread::currentDtapeTask();
	};

	static dtape_thread_t* dtape_hook_current_thread(void) {
		return DarlingServer::Thread::currentDtapeThread();
	};

	static void dtape_hook_timer_arm(uint64_t deadline_ns, bool override) {
		auto& server = DarlingServer::Server::sharedInstance();

		if (deadline_ns == UINT64_MAX) {
			deadline_ns = 0;
		}

		struct itimerspec newSpec;
		memset(&newSpec.it_interval, 0, sizeof(newSpec.it_interval));
		newSpec.it_value.tv_sec = deadline_ns / 1000000000ull;
		newSpec.it_value.tv_nsec = deadline_ns % 1000000000ull;

		std::unique_lock lock(server._timerLock);

		if (!override && server._currentTimerDeadline != 0 && deadline_ns >= server._currentTimerDeadline) {
			return;
		}

		if (server._currentTimerDeadline == deadline_ns) {
			return;
		}

		if (timerfd_settime(server._timerFD, TFD_TIMER_ABSTIME, &newSpec, NULL) < 0) {
			throw std::system_error(errno, std::generic_category(), "Failed to set timerfd expiration deadline");
		}
		server._currentTimerDeadline = deadline_ns;
	};

	static void dtape_hook_log(dtape_log_level_t level, const char* message) {
		static const auto log = DarlingServer::Log("dtape");
		DarlingServer::Log::Type logType;
		switch (level) {
			case dtape_log_level_debug:
				logType = DarlingServer::Log::Type::Debug;
				break;
			case dtape_log_level_info:
				logType = DarlingServer::Log::Type::Info;
				break;
			case dtape_log_level_warning:
				logType = DarlingServer::Log::Type::Warning;
				break;
			case dtape_log_level_error:
			default:
				logType = DarlingServer::Log::Type::Error;
				break;
		}
		if (!log.isEnabled(logType)) {
			return;
		}
		auto process = DarlingServer::Process::currentProcess();
		auto thread = DarlingServer::Thread::currentThread();
		pid_t pid = process ? process->id() : -1;
		pid_t nspid = process ? process->nsid() : -1;
		pid_t tid = thread ? thread->id() : -1;
		pid_t nstid = thread ? thread->nsid() : -1;
        if (level == dtape_log_level_warning) {
            int kind = -1;
            if (strstr(message, "stub: proc_get_effective_thread_policy:")) kind = 0;
            else if (!strcmp(message, "Trying to lock mutex without an active thread!")) kind = 1;
            else if (!strcmp(message, "Trying to unlock mutex without an active thread!")) kind = 2;
            if (kind >= 0) {
                uint64_t count = xsim_warning_count(process, kind);
                if (!XsimWarningRate::emit(count)) return;
                if (count > 5) {
                    log.warning() << pid << "(" << nspid << "): repeated warning kind=" << kind
                        << " total=" << count << " suppressed=" << count - 5 - count/10000
                        << " latest=" << message << log.endLog;
                    return;
                }
            }
        }
		switch (level) {
			case dtape_log_level_debug:
				log.debug() << pid << "(" << nspid << "):" << tid << "(" << nstid << "): " << message << log.endLog;
				break;
			case dtape_log_level_info:
				log.info() << pid << "(" << nspid << "):" << tid << "(" << nstid << "): " << message << log.endLog;
				break;
			case dtape_log_level_warning:
				log.warning() << pid << "(" << nspid << "):" << tid << "(" << nstid << "): " << message << log.endLog;
				break;
			case dtape_log_level_error:
			default:
				log.error() << pid << "(" << nspid << "):" << tid << "(" << nstid << "): " << message << log.endLog;
				break;
		}
	};

	static void dtape_hook_get_load_info(dtape_load_info_t* load_info) {
		load_info->task_count = DarlingServer::processRegistry().size();
		load_info->thread_count = DarlingServer::threadRegistry().size();
	};

	static void dtape_hook_thread_terminate(void* thread_context) {
		static_cast<DarlingServer::Thread*>(thread_context)->terminate();
	};

	static dtape_thread_t* dtape_hook_thread_create_kernel(void) {
		auto thread = std::make_shared<DarlingServer::Thread>(DarlingServer::Thread::KernelThreadConstructorTag());
		thread->registerWithProcess();
		DarlingServer::threadRegistry().registerEntry(thread, true);
		return thread->_dtapeThread;
	};

	static void dtape_hook_thread_setup(void* thread_context, dtape_thread_continuation_callback_f startupCallback, void* startupCallbackContext) {
		static_cast<DarlingServer::Thread*>(thread_context)->setupKernelThread([=]() {
			startupCallback(startupCallbackContext);
		});
	};

	static void dtape_hook_thread_set_pending_signal(void* thread_context, int pending_signal) {
		static_cast<DarlingServer::Thread*>(thread_context)->setPendingSignal(pending_signal);
	};

	static void dtape_hook_thread_set_pending_call_override(void* thread_context, bool pending_call_override) {
		static_cast<DarlingServer::Thread*>(thread_context)->setPendingCallOverride(pending_call_override);
	};

	static dtape_thread_t* dtape_hook_thread_lookup(int id, bool id_is_nsid, bool retain) {
		auto& registry = DarlingServer::threadRegistry();
		auto maybeThread = (id_is_nsid) ? registry.lookupEntryByNSID(id) : registry.lookupEntryByID(id);
		if (!maybeThread) {
			return nullptr;
		}
		auto thread = *maybeThread;
		// a thread that has died may be freed at any moment
		return retain ? thread->retainDuctTapeThread() : thread->_dtapeThread;
	};

	static dtape_thread_t* dtape_hook_thread_lookup_eternal(dtape_eternal_id_t eid, bool retain) {
		auto& registry = DarlingServer::threadRegistry();
		auto maybeThread = registry.lookupEntryByEternalID(eid);
		if (!maybeThread) {
			return nullptr;
		}
		auto thread = *maybeThread;
		// a thread that has died may be freed at any moment
		return retain ? thread->retainDuctTapeThread() : thread->_dtapeThread;
	};

	static dtape_thread_state_t dtape_hook_thread_get_state(void* thread_context) {
		return static_cast<dtape_thread_state_t>(static_cast<DarlingServer::Thread*>(thread_context)->getRunState());
	};

	// Reads the CPU times in a /proc/<pid>/stat or /proc/<pid>/task/<tid>/stat file.
	static bool readCpuTimes(const std::string& path, dtape_cpu_times_t* times) {
		std::ifstream file(path);
		std::string line;
		if (!std::getline(file, line)) {
			return false;
		}
		// The name, in parentheses, may contain anything. The state after it is field 3.
		auto nameEnd = line.rfind(')');
		if (nameEnd == std::string::npos) {
			return false;
		}
		std::istringstream fields(line.substr(nameEnd + 1));
		std::string skipped;
		for (int field = 3; field < 14; ++field) {
			fields >> skipped;
		}
		uint64_t user = 0, system = 0, started = 0;
		fields >> user >> system;
		for (int field = 16; field < 22; ++field) {
			fields >> skipped;
		}
		if (!(fields >> started)) {
			return false;
		}

		const uint64_t tick = 1000000 / sysconf(_SC_CLK_TCK);
		struct timespec now;
		clock_gettime(CLOCK_BOOTTIME, &now);
		const uint64_t uptime = now.tv_sec * 1000000ull + now.tv_nsec / 1000;
		times->user_us = user * tick;
		times->system_us = system * tick;
		times->age_us = uptime > started * tick ? uptime - started * tick : 0;
		return true;
	};

	static bool dtape_hook_thread_get_cpu_times(void* thread_context, dtape_cpu_times_t* times) {
		auto thread = static_cast<DarlingServer::Thread*>(thread_context);
		auto process = thread->process();
		return process && readCpuTimes("/proc/" + std::to_string(process->id()) + "/task/" + std::to_string(thread->id()) + "/stat", times);
	};

	static bool dtape_hook_task_get_cpu_times(void* task_context, dtape_cpu_times_t* times) {
		return readCpuTimes("/proc/" + std::to_string(static_cast<DarlingServer::Process*>(task_context)->id()) + "/stat", times);
	};

	static int dtape_hook_thread_send_signal(void* thread_context, int signal) {
		try {
			static_cast<DarlingServer::Thread*>(thread_context)->sendSignal(signal);
			return 0;
		} catch (std::system_error e) {
			return -e.code().value();
		}
	};

	static void dtape_hook_thread_context_dispose(void* thread_context) {
		static_cast<DarlingServer::Thread*>(thread_context)->_dispose();
	};

	static dtape_eternal_id_t dtape_hook_thread_eternal_id(void* thread_context) {
		if (!thread_context) {
			return DarlingServer::EternalIDInvalid;
		}
		return static_cast<DarlingServer::Thread*>(thread_context)->eternalID();
	};

	static void dtape_hook_current_thread_interrupt_disable(void) {
		DarlingServer::Thread::interruptDisable();
	};

	static void dtape_hook_current_thread_interrupt_enable(void) {
		DarlingServer::Thread::interruptEnable();
	};

	static void dtape_hook_current_thread_syscall_return(int result_code) {
		DarlingServer::Thread::syscallReturn(result_code);
		throw std::runtime_error("dtape_hook_current_thread_syscall_return returned during inline call");
	};

	static void dtape_hook_current_thread_set_bsd_retval(uint32_t retval) {
		DarlingServer::Thread::currentThread()->_bsdReturnValue = retval;
	};

	static bool dtape_hook_task_read_memory(void* task_context, uintptr_t remote_address, void* local_buffer, size_t length) {
		return static_cast<DarlingServer::Process*>(task_context)->readMemory(remote_address, local_buffer, length);
	};

	static bool dtape_hook_task_write_memory(void* task_context, uintptr_t remote_address, const void* local_buffer, size_t length) {
		return static_cast<DarlingServer::Process*>(task_context)->writeMemory(remote_address, local_buffer, length);
	};

	static dtape_task_t* dtape_hook_task_lookup(int id, bool id_is_nsid, bool retain) {
		auto& registry = DarlingServer::processRegistry();
		auto maybeProcess = (id_is_nsid) ? registry.lookupEntryByNSID(id) : registry.lookupEntryByID(id);
		if (!maybeProcess) {
			return nullptr;
		}
		auto process = *maybeProcess;
		return process->lookupTask(retain, true);
	};

	static dtape_task_t* dtape_hook_task_lookup_eternal(dtape_eternal_id_t eid, bool retain) {
		auto& registry = DarlingServer::processRegistry();
		auto maybeProcess = registry.lookupEntryByEternalID(eid);
		if (!maybeProcess) {
			return nullptr;
		}
		auto process = *maybeProcess;
		return process->lookupTask(retain, false);
	};

	static void dtape_hook_task_get_memory_info(void* task_context, dtape_memory_info_t* memory_info) {
		auto info = static_cast<DarlingServer::Process*>(task_context)->memoryInfo();
		memory_info->virtual_size = info.virtualSize;
		memory_info->resident_size = info.residentSize;
		memory_info->resident_peak = info.residentPeak;
		memory_info->internal_size = info.internalSize;
		memory_info->external_size = info.externalSize;
		memory_info->swapped_size = info.swappedSize;
		memory_info->page_size = info.pageSize;
		memory_info->region_count = info.regionCount;
	};

	static bool dtape_hook_task_get_memory_region_info(void* task_context, uintptr_t address, dtape_memory_region_info_t* memory_region_info) {
		int protection;
		try {
			auto info = static_cast<DarlingServer::Process*>(task_context)->memoryRegionInfo(address);
			memory_region_info->start_address = info.startAddress;
			memory_region_info->page_count = info.pageCount;
			memory_region_info->map_offset = info.mapOffset;
			protection = info.protection;
			memory_region_info->shared = info.shared;
			memory_region_info->dev_major = info.devMajor;
			memory_region_info->dev_minor = info.devMinor;
			memory_region_info->inode = info.inode;
		} catch (...) {
			return false;
		}
		memory_region_info->protection = dtape_memory_protection_none;
		if (protection & PROT_READ) {
			// for some reason, we can't just do `|=`;
			// the compiler complains about "can't assign `int` to `dtape_memory_protection`" or something like that
			memory_region_info->protection = (dtape_memory_protection_t)(memory_region_info->protection | dtape_memory_protection_read);
		}
		if (protection & PROT_WRITE) {
			memory_region_info->protection = (dtape_memory_protection_t)(memory_region_info->protection | dtape_memory_protection_write);
		}
		if (protection & PROT_EXEC) {
			memory_region_info->protection = (dtape_memory_protection_t)(memory_region_info->protection | dtape_memory_protection_execute);
		}
		return true;
	};

	static int dtape_hook_task_remap_info(void* context, uintptr_t address,
            dtape_memory_region_info_t* region, int* maximum, int* inheritance) {
        if (!dtape_hook_task_get_memory_region_info(context, address, region)) return 1;
        auto process = static_cast<DarlingServer::Process*>(context);
        return xsim_remap_smaps_pid(process->id(), address, *maximum, *inheritance) ? 0 : 46;
    }
    static int dtape_hook_task_remap_file(void* context, int fd, size_t pages,
            int protection, uintptr_t address, size_t offset, int flags,
            int copy, int inheritance, uintptr_t* result) {
        try {
            if (copy && inheritance != 0) protection |= 0x20000000;
            if (inheritance == 2) protection |= 0x40000000;
            *result = static_cast<DarlingServer::Process*>(context)->mapFile(fd, pages,
                protection, address, offset, flags & dtape_memory_flag_fixed,
                flags & dtape_memory_flag_overwrite);
            if ((flags & dtape_memory_flag_fixed) && *result != address) {
                static_cast<DarlingServer::Process*>(context)->freePages(*result, pages);
                return 3;
            }
            return 0;
        } catch (const std::system_error& error) {
            return xsim_remap_errno(error.code().value());
        }
    }

	static bool dtape_hook_task_map_files_blocked(void) {
		return Xsim::isProcMapFilesBlocked();
	}

	static bool dtape_hook_task_vma_identity(void* task_context, uintptr_t start, uintptr_t end, uint32_t* dev_major, uint32_t* dev_minor, uint64_t* inode) {
		auto* proc = static_cast<DarlingServer::Process*>(task_context);
		int pid = proc->id();
		auto mapsFd = proc->cachedProcMapsFd();
		Xsim::RegionVmaIdentity vma{};
		if (!Xsim::lookupProcessVmaIdentity(pid, start, end, vma, mapsFd ? mapsFd->fd() : -1)) {
			return false;
		}
		if (dev_major) *dev_major = vma.devMajor;
		if (dev_minor) *dev_minor = vma.devMinor;
		if (inode) *inode = static_cast<uint64_t>(vma.inode);
		return true;
	}

	static int dtape_hook_task_open_region_backing(void* task_context, uintptr_t start, uintptr_t end, bool writable, bool* map_files_blocked, uint32_t* dev_major, uint32_t* dev_minor, uint64_t* inode, int* cache_fd, bool* cache_writable, char* diag_buf, size_t diag_size) {
		auto* proc = static_cast<DarlingServer::Process*>(task_context);
		int pid = proc->id();
		auto mapsFd = proc->cachedProcMapsFd();
		auto pidFd = proc->cachedLinuxPidFd();
		Xsim::RegionVmaIdentity known{
			dev_major ? *dev_major : 0U,
			dev_minor ? *dev_minor : 0U,
			inode ? static_cast<unsigned long long>(*inode) : 0ULL,
			inode && *inode != 0,
		};
		Xsim::RegionVmaIdentity vma{};
		std::string diag;
		int fd = Xsim::openRegionBackingFd(
			pid,
			start,
			end,
			writable,
			map_files_blocked,
			&vma,
			cache_fd,
			cache_writable,
			known.valid ? &known : nullptr,
			(diag_buf && diag_size > 0) ? &diag : nullptr,
			mapsFd ? mapsFd->fd() : -1,
			pidFd ? pidFd->fd() : -1);
		if (dev_major) *dev_major = vma.devMajor;
		if (dev_minor) *dev_minor = vma.devMinor;
		if (inode) *inode = static_cast<uint64_t>(vma.inode);
		if (fd < 0 && diag_buf && diag_size > 0) {
			std::snprintf(diag_buf, diag_size, "%s", diag.c_str());
		}
		return fd;
	}

	static bool dtape_hook_task_vma_inode_mapped(void* task_context, uint32_t dev_major, uint32_t dev_minor, uint64_t inode) {
		auto* proc = static_cast<DarlingServer::Process*>(task_context);
		int pid = proc->id();
		auto mapsFd = proc->cachedProcMapsFd();
		return Xsim::processHasVmaInode(pid, dev_major, dev_minor, static_cast<unsigned long long>(inode), mapsFd ? mapsFd->fd() : -1);
	}

	static void dtape_hook_task_filter_mapped_vma_inodes(void* task_context, const dtape_vma_inode_key_t* keys, bool* still_mapped, size_t count) {
		auto* proc = static_cast<DarlingServer::Process*>(task_context);
		int pid = proc->id();
		if (!keys || !still_mapped || count == 0) {
			return;
		}
		auto mapsFd = proc->cachedProcMapsFd();
		std::vector<Xsim::RegionVmaIdentity> vmas;
		vmas.reserve(count);
		for (size_t i = 0; i < count; ++i) {
			vmas.push_back(Xsim::RegionVmaIdentity{
				keys[i].dev_major,
				keys[i].dev_minor,
				static_cast<unsigned long long>(keys[i].inode),
				keys[i].inode != 0,
			});
		}
		Xsim::filterMappedSharedVmaInodes(pid, vmas.data(), still_mapped, count, mapsFd ? mapsFd->fd() : -1);
	}

	static int dtape_hook_task_lookup_registered_backing(void* task_context, uint32_t dev_major, uint32_t dev_minor, uint64_t inode, bool writable) {
		return static_cast<DarlingServer::Process*>(task_context)->lookupRegisteredBackingFd(dev_major, dev_minor, inode, writable);
	}

	static bool dtape_hook_task_has_registered_backing(void* task_context, uint32_t dev_major, uint32_t dev_minor, uint64_t inode, bool writable) {
		return static_cast<DarlingServer::Process*>(task_context)->hasRegisteredBacking(dev_major, dev_minor, inode, writable);
	}

	static void dtape_hook_task_cache_registered_backing(void* task_context, uint32_t dev_major, uint32_t dev_minor, uint64_t inode, int fd, bool writable) {
		static_cast<DarlingServer::Process*>(task_context)->cacheRegisteredBackingFd(dev_major, dev_minor, inode, fd, writable);
	}

	static bool dtape_hook_task_named_overlap(void* task_context, uint64_t address, uint64_t size) {
		return static_cast<DarlingServer::Process*>(task_context)->namedMappingOverlap(address, size);
	}

	static bool dtape_hook_task_named_has_partial_overlap(void* task_context, uint64_t start, uint64_t end) {
		return static_cast<DarlingServer::Process*>(task_context)->namedMappingHasPartialOverlap(start, end);
	}

	static void dtape_hook_task_named_add(void* task_context, uint64_t address, uint64_t size, int maximum) {
		static_cast<DarlingServer::Process*>(task_context)->namedMappingAdd(address, size, maximum);
	}

	static void dtape_hook_task_named_remove_covered(void* task_context, uint64_t start, uint64_t end) {
		static_cast<DarlingServer::Process*>(task_context)->namedMappingRemoveCovered(start, end);
	}

	static int dtape_hook_task_named_check_protect(void* task_context, uint64_t start, uint64_t size, bool set_maximum, int new_protection) {
		return static_cast<DarlingServer::Process*>(task_context)->namedMappingCheckProtect(start, size, set_maximum, new_protection);
	}

	static uintptr_t dtape_hook_task_allocate_pages(void* task_context, size_t page_count, int protection, uintptr_t address_hint, dtape_memory_flags_t flags) {
		try {
			return static_cast<DarlingServer::Process*>(task_context)->allocatePages(page_count, protection, address_hint, flags & dtape_memory_flag_fixed, flags & dtape_memory_flag_overwrite);
		} catch (std::system_error e) {
			return 0;
		}
	};

	static int dtape_hook_task_free_pages(void* task_context, uintptr_t address, size_t page_count) {
		try {
			static_cast<DarlingServer::Process*>(task_context)->freePages(address, page_count);
			return 0;
		} catch (std::system_error e) {
			return -1;
		}
	};

	static uintptr_t dtape_hook_task_map_file(void* task_context, int fd, size_t page_count, int protection, uintptr_t address_hint, size_t page_offset, dtape_memory_flags_t flags) {
		try {
			return static_cast<DarlingServer::Process*>(task_context)->mapFile(fd, page_count, protection, address_hint, page_offset, flags & dtape_memory_flag_fixed, flags & dtape_memory_flag_overwrite, flags & dtape_memory_flag_private);
		} catch (std::system_error e) {
			return 0;
		}
	};

	static bool dtape_hook_fd_identity(int fd, uint64_t* device, uint64_t* inode) {
		struct stat st;
		if (fstat(fd, &st) < 0) {
			return false;
		}
		*device = ((uint64_t)major(st.st_dev) << 32) | minor(st.st_dev);
		*inode = st.st_ino;
		return true;
	};

	static uintptr_t dtape_hook_task_get_next_region(void* task_context, uintptr_t address) {
		// a dead process has no regions; getNextRegion()'s ESRCH must not be thrown through the duct-tape's C code
		try {
			return static_cast<DarlingServer::Process*>(task_context)->getNextRegion(address);
		} catch (...) {
			return 0;
		}
	};

	static int dtape_hook_task_change_protection(void* task_context, uintptr_t address, size_t page_count, int protection) {
		try {
			static_cast<DarlingServer::Process*>(task_context)->changeProtection(address, page_count, protection);
			return 0;
		} catch (const std::system_error& e) {
			return e.code().value() ? e.code().value() : EIO;
		}
	};

	static bool dtape_hook_task_sync_memory(void* task_context, uintptr_t address, size_t size, int sync_flags) {
		try {
			static_cast<DarlingServer::Process*>(task_context)->syncMemory(address, size, sync_flags);
			return true;
		} catch (std::system_error e) {
			return false;
		}
	};

	static void dtape_hook_task_context_dispose(void* task_context) {
		static_cast<DarlingServer::Process*>(task_context)->_dispose();
	};

	static int dtape_hook_task_linux_pid(void* task_context) {
		return static_cast<DarlingServer::Process*>(task_context)->id();
	};

	static dtape_eternal_id_t dtape_hook_task_eternal_id(void* task_context) {
		if (!task_context) {
			return DarlingServer::EternalIDInvalid;
		}
		return static_cast<DarlingServer::Process*>(task_context)->eternalID();
	};

#if DSERVER_EXTENDED_DEBUG
	static void dtape_hook_task_register_name(void* task_context, uint32_t name, uintptr_t pointer) {
		static_cast<DarlingServer::Process*>(task_context)->_registerName(name, pointer);
	};

	static void dtape_hook_task_unregister_name(void* task_context, uint32_t name) {
		static_cast<DarlingServer::Process*>(task_context)->_unregisterName(name);
	};

	static void dtape_hook_task_add_port_set_member(void* task_context, dtape_port_set_id_t port_set, dtape_port_id_t member) {
		static_cast<DarlingServer::Process*>(task_context)->_addPortSetMember(port_set, member);
	};

	static void dtape_hook_task_remove_port_set_member(void* task_context, dtape_port_set_id_t port_set, dtape_port_id_t member) {
		static_cast<DarlingServer::Process*>(task_context)->_removePortSetMember(port_set, member);
	};

	static void dtape_hook_task_clear_port_set(void* task_context, dtape_port_set_id_t port_set) {
		static_cast<DarlingServer::Process*>(task_context)->_clearPortSet(port_set);
	};
#endif

	static void dtape_hook_sq_futex_wake(void* address, int count) {
		// the region is a shared memfd mapping, so the wake is a shared (not private) futex operation
		syscall(SYS_futex, address, FUTEX_WAKE, count, nullptr, nullptr, 0);
	};

	static void dtape_hook_sq_region_release(void* s_map, size_t s_size, void* q_map, size_t q_size) {
		munmap(s_map, s_size);
		munmap(q_map, q_size);
	};

	static constexpr dtape_hooks_t dtape_hooks = {
		.current_task = dtape_hook_current_task,
		.current_thread = dtape_hook_current_thread,

		.timer_arm = dtape_hook_timer_arm,

		.log = dtape_hook_log,
		.get_load_info = dtape_hook_get_load_info,

		.thread_suspend = dtape_hook_thread_suspend,
		.thread_resume = dtape_hook_thread_resume,
		.thread_terminate = dtape_hook_thread_terminate,
		.thread_create_kernel = dtape_hook_thread_create_kernel,
		.thread_setup = dtape_hook_thread_setup,
		.thread_set_pending_signal = dtape_hook_thread_set_pending_signal,
		.thread_set_pending_call_override = dtape_hook_thread_set_pending_call_override,
		.thread_lookup = dtape_hook_thread_lookup,
		.thread_lookup_eternal = dtape_hook_thread_lookup_eternal,
		.thread_get_state = dtape_hook_thread_get_state,
		.thread_get_cpu_times = dtape_hook_thread_get_cpu_times,
		.thread_send_signal = dtape_hook_thread_send_signal,
		.thread_context_dispose = dtape_hook_thread_context_dispose,
		.thread_eternal_id = dtape_hook_thread_eternal_id,

		.current_thread_interrupt_disable = dtape_hook_current_thread_interrupt_disable,
		.current_thread_interrupt_enable = dtape_hook_current_thread_interrupt_enable,
		.current_thread_syscall_return = dtape_hook_current_thread_syscall_return,
		.current_thread_set_bsd_retval = dtape_hook_current_thread_set_bsd_retval,

		.task_read_memory = dtape_hook_task_read_memory,
		.task_write_memory = dtape_hook_task_write_memory,
		.task_lookup = dtape_hook_task_lookup,
		.task_lookup_eternal = dtape_hook_task_lookup_eternal,
		.task_get_memory_info = dtape_hook_task_get_memory_info,
		.task_get_cpu_times = dtape_hook_task_get_cpu_times,
		.task_get_memory_region_info = dtape_hook_task_get_memory_region_info,
		.task_allocate_pages = dtape_hook_task_allocate_pages,
		.task_free_pages = dtape_hook_task_free_pages,
		.task_map_file = dtape_hook_task_map_file,
		.fd_identity = dtape_hook_fd_identity,
		.task_get_next_region = dtape_hook_task_get_next_region,
		.task_change_protection = dtape_hook_task_change_protection,
		.task_sync_memory = dtape_hook_task_sync_memory,
		.task_context_dispose = dtape_hook_task_context_dispose,
		.task_eternal_id = dtape_hook_task_eternal_id,
		.task_linux_pid = dtape_hook_task_linux_pid,
        .task_remap_info = dtape_hook_task_remap_info,
        .task_remap_file = dtape_hook_task_remap_file,
        .task_map_files_blocked = dtape_hook_task_map_files_blocked,
        .task_vma_identity = dtape_hook_task_vma_identity,
        .task_open_region_backing = dtape_hook_task_open_region_backing,
        .task_vma_inode_mapped = dtape_hook_task_vma_inode_mapped,
        .task_filter_mapped_vma_inodes = dtape_hook_task_filter_mapped_vma_inodes,
        .task_lookup_registered_backing = dtape_hook_task_lookup_registered_backing,
        .task_has_registered_backing = dtape_hook_task_has_registered_backing,
        .task_cache_registered_backing = dtape_hook_task_cache_registered_backing,
        .task_named_overlap = dtape_hook_task_named_overlap,
        .task_named_has_partial_overlap = dtape_hook_task_named_has_partial_overlap,
        .task_named_add = dtape_hook_task_named_add,
        .task_named_remove_covered = dtape_hook_task_named_remove_covered,
        .task_named_check_protect = dtape_hook_task_named_check_protect,
		.sq_futex_wake = dtape_hook_sq_futex_wake,
		.sq_region_release = dtape_hook_sq_region_release,

#if DSERVER_EXTENDED_DEBUG
		.task_register_name = dtape_hook_task_register_name,
		.task_unregister_name = dtape_hook_task_unregister_name,
		.task_add_port_set_member = dtape_hook_task_add_port_set_member,
		.task_remove_port_set_member = dtape_hook_task_remove_port_set_member,
		.task_clear_port_set = dtape_hook_task_clear_port_set,
#endif
	};
};

// bind() uses sun_path as a NUL-terminated string and strncpy() would silently cut a longer path, leaving the socket under the cut name
void DarlingServer::checkSocketPathLength(const std::string& path) {
	struct sockaddr_un addr;
	if (path.size() >= sizeof(addr.sun_path)) {
		throw std::runtime_error("darlingserver socket path is " + std::to_string(path.size()) + " bytes, over the " + std::to_string(sizeof(addr.sun_path) - 1) + "-byte limit of sun_path: " + path + "; use a shorter prefix path");
	}
}

DarlingServer::Server::Server(std::string prefix):
	_prefix(prefix),
	_socketPath(_prefix + "/.darlingserver.sock"),
	_workQueue(std::bind(&Server::_worker, this, std::placeholders::_1))
{
	sharedInstancePointer = this;

	// remove the old socket (if it exists)
	unlink(_socketPath.c_str());

	// create the socket
	_listenerSocket = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (_listenerSocket < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to create socket");
	}

	int passCred = 1;
	if (setsockopt(_listenerSocket, SOL_SOCKET, SO_PASSCRED, &passCred, sizeof(passCred)) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to set SO_PASSCRED on socket");
	}

	struct sockaddr_un addr;
	addr.sun_family = AF_UNIX;
	addr.sun_path[sizeof(addr.sun_path) - 1] = '\0';
	strncpy(addr.sun_path, _socketPath.c_str(), sizeof(addr.sun_path) - 1);

	if (bind(_listenerSocket, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to bind socket");
	}

	_wakeupFD = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	if (_wakeupFD < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to create eventfd for on-demand epoll wakeups");
	}
	// until this is set the handler's write fails harmlessly with EBADF
	_stateDumpWakeFD = _wakeupFD;

	_epollFD = epoll_create1(EPOLL_CLOEXEC);
	if (_epollFD < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to create epoll context");
	}

	struct epoll_event settings;
	settings.data.ptr = this;
	settings.events = EPOLLIN | EPOLLET;

	if (epoll_ctl(_epollFD, EPOLL_CTL_ADD, _listenerSocket, &settings) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to add listener socket to epoll context");
	}

	_inbox.setRecvBufferSize(2304);

	settings.data.ptr = &_wakeupFD;
	settings.events = EPOLLIN;

	if (epoll_ctl(_epollFD, EPOLL_CTL_ADD, _wakeupFD, &settings) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to add eventfd to epoll context");
	}

	_outbox.setMessageArrivalNotificationCallback([this]() {
		// we don't really have to worry about the eventfd overflowing;
		// if it does, that means the main loop has been waiting a LONG time for the listener socket to become writable again.
		// in that case, we don't really care if the eventfd is being incremented; we can't send anything anyways.
		// once the socket becomes writable again, the eventfd will be monitored again.
		eventfd_write(_wakeupFD, 1);
	});

	_timerFD = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
	if (_timerFD < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to create timer descriptor");
	}

	settings.data.ptr = &_timerFD;
	settings.events = EPOLLIN;

	if (epoll_ctl(_epollFD, EPOLL_CTL_ADD, _timerFD, &settings) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to add timer descriptor to epoll context");
	}
};

DarlingServer::Server::~Server() {
	// the SIGUSR1 handler writes to this descriptor from any thread; once it is closed the number can belong to anything else
	_stateDumpWakeFD = -1;
	close(_epollFD);
	close(_wakeupFD);
	close(_listenerSocket);
	unlink(_socketPath.c_str());
};

extern "C" int dtape_min_log_level;

uint64_t DarlingServer::Server::monotonicNs() {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
};

static std::atomic<int> profileEventFD{-1};
static_assert(std::atomic<int>::is_always_lock_free);

// inbound messages whose Call::callFromMessage threw; touched only by the main loop
static uint64_t unroutableDropped = 0;

uint64_t DarlingServer::Server::unroutableDropCount() {
	return unroutableDropped;
};

// SIGUSR1 can interrupt a stats writer. Only wake the listener here.
void DarlingServer::Server::requestProfileDump() {
	const int saved = errno;
	const int fd = profileEventFD.load(std::memory_order_relaxed);
	const uint64_t one = 1;
	if (fd >= 0) {
		while (write(fd, &one, sizeof(one)) < 0 && errno == EINTR) {}
	}
	errno = saved;
}

// A callback can throw for what a guest sends, such as a short message on a kqueue channel. The exception
// would leave the main loop and end the server, so only the monitor goes.
void DarlingServer::Server::_dropMonitorThatThrew(std::shared_ptr<Monitor> monitor, const char* what) {
	serverLog.error() << "The callback of a monitor threw (" << what << "); the monitor is dropped" << serverLog.endLog;
	try {
		removeMonitor(monitor);
	} catch (const std::exception& e) {
		// The callback may have closed its descriptor already.
		serverLog.error() << "The monitor could not be removed (" << e.what() << ")" << serverLog.endLog;
	}
};

void DarlingServer::Server::requestStateDump() {
	_stateDumpRequested = true;
	// the loop may be asleep in epoll_wait; the result is ignored, a full eventfd already means a wake-up is pending
	(void)!eventfd_write(_stateDumpWakeFD, 1);
};

void DarlingServer::Server::_dumpState() {
	try {
		// one string, one log call: log messages are written without a lock and would interleave with other threads' lines
		std::ostringstream out;
		const auto threads = threadRegistry().copyEntries();
		out << "state dump: server pid=" << getpid() << " prefix=" << _prefix
			<< " uptimeMs=" << (monotonicNs() - _startNs) / 1000000
			<< " processes=" << processRegistry().size() << " threads=" << threads.size()
			<< " outgoingDrops=" << MessageQueue::outgoingDropCount()
			<< " receiveBufferDrops=" << MessageQueue::incomingDropCount()
			<< " unroutableDrops=" << unroutableDropped << "\n";
		for (const auto& thread: threads) {
			thread->describeState(out);
			out << "\n";
		}
		serverLog.error() << out.str() << serverLog.endLog;
	} catch (const std::exception& e) {
		serverLog.error() << "state dump failed: " << e.what() << serverLog.endLog;
	}
};

void DarlingServer::Server::start() {
	Log::ensureInitialized();
	{
		const auto dtapeLog = DarlingServer::Log("dtape");
		if (dtapeLog.isEnabled(Log::Type::Debug)) {
			dtape_min_log_level = dtape_log_level_debug;
		} else if (dtapeLog.isEnabled(Log::Type::Info)) {
			dtape_min_log_level = dtape_log_level_info;
		} else if (dtapeLog.isEnabled(Log::Type::Warning)) {
			dtape_min_log_level = dtape_log_level_warning;
		} else {
			dtape_min_log_level = dtape_log_level_error;
		}
	}

	Thread::interruptDisable();
	dtape_init(&DTapeHooks::dtape_hooks);
	Thread::interruptEnable();

	// force the kernel process to be created now
	Process::kernelProcess();

	std::thread catalogInitThread([]() {
		(void)Xsim::SignatureCatalog::get();
	});

	// perform dtape initialization that requires a microthread context
	Thread::kernelSync(dtape_init_in_thread);

	_startNs = monotonicNs();

	xsimIOKitPowerStart();
	catalogInitThread.join();

	constexpr size_t receiveBudget = 32;
	std::vector<Message> inboxBatch;
	inboxBatch.reserve(receiveBudget);
	std::vector<WorkItem> workBatch;
	workBatch.reserve(receiveBudget);

	const bool profiling = Call::callStatsEnabled();
	std::vector<std::shared_ptr<Call>> profiled;
	FD profileFD;
	struct ProfileEventGuard {
		std::atomic<int>& fd;
		~ProfileEventGuard() { fd.store(-1, std::memory_order_release); }
	} profileEventGuard{profileEventFD};
	if (profiling) {
		profiled.reserve(receiveBudget);
		profileFD = FD(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK));
		epoll_event event{};
		event.data.ptr = &profileFD;
		event.events = EPOLLIN;
		if (!profileFD || epoll_ctl(_epollFD, EPOLL_CTL_ADD, profileFD.fd(), &event) < 0) {
			throw std::system_error(errno, std::generic_category(), "Failed to monitor profile requests");
		}
		profileEventFD.store(profileFD.fd(), std::memory_order_release);
	}
	ProcessRegistrations registrations;
	epoll_event registrationEvent{};
	registrationEvent.data.ptr = &registrations;
	registrationEvent.events = EPOLLIN;
	if (epoll_ctl(_epollFD, EPOLL_CTL_ADD, registrations.fd(), &registrationEvent) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to monitor process registrations");
	}
	std::unique_ptr<ProcessRegistrations::Job> ready;
	bool registrationReady = false;

	while (true) {
		// first, before any path that `continue`s: the EINTR path below skips everything after `epoll_wait`
		if (_stateDumpRequested.exchange(false)) {
			_dumpState();
		}

		bool first = false;
		if (!ready && registrationReady) {
			registrationReady = false;
			ready = registrations.complete();
			auto& process = ready->process;
			try {
				if (ready->error) std::rethrow_exception(ready->error);
				if (!process->registrationAlive()) {
					throw std::runtime_error("Process exited during registration");
				}
				if (!processRegistry().registerEntry(process)) {
					throw std::runtime_error("Conflicting process registration");
				}
				monitorProcess(process);
				first = true;
			} catch (const std::exception& e) {
				serverLog.error() << "Registration failed for PID " << ready->first.pid() << ": " << e.what() << serverLog.endLog;
				if (process) process->notifyDead();
				ready.reset();
			} catch (...) {
				serverLog.error() << "Registration failed for PID " << ready->first.pid() << ": unknown exception" << serverLog.endLog;
				if (process) process->notifyDead();
				ready.reset();
			}
			registrations.published();
		}
		if (ready || _canRead) {
			if (ready) {
				if (first) inboxBatch.push_back(std::move(ready->first));
				while (inboxBatch.size() < receiveBudget && !ready->waiting.empty()) {
					inboxBatch.push_back(std::move(ready->waiting.front()));
					ready->waiting.pop_front();
				}
			} else {
				_canRead = _inbox.receiveMany(_listenerSocket, receiveBudget);
				const auto received = profiling ? RpcProfile::now() : 0;
				_inbox.drainTo(inboxBatch);
				if (profiling) for (auto& msg : inboxBatch) msg.receivedAt = received;
			}
			for (auto& msg : inboxBatch) {
				auto senderPid = msg.pid();
				std::shared_ptr<DarlingServer::Call> call;
				try {
					if (!ready && registrations.hold(msg)) continue;
					if (ready && ready->process->_dead) break;
					call = Call::callFromMessage(std::move(msg), registrations, first && &msg == inboxBatch.data());
				} catch (const std::exception& e) {
					serverLog.error() << "Dropping message from PID " << senderPid << " (its client gets no reply): " << e.what() << " (" << ++unroutableDropped << " so far)" << serverLog.endLog;
					continue;
				}
				if (call) {
					workBatch.push_back(call->thread());
					if (profiling && call->profile.decode) profiled.push_back(call);
				}
			}
			_inbox.recycleMessages(inboxBatch);
			if (!profiled.empty()) {
				const auto published = RpcProfile::now();
				for (auto& call : profiled) call->profile.publish(published);
				profiled.clear();
			}
			_workQueue.pushMany(workBatch);
			if (ready && (ready->waiting.empty() || ready->process->_dead)) ready.reset();
		}

		if (_wakeupFired) {
			// reset the eventfd only when it actually fired
			_wakeupFired = false;
			eventfd_t value;
			eventfd_read(_wakeupFD, &value);
		}

		if (_canWrite && _outbox.hasQueuedFast()) {
			_canWrite = _outbox.sendMany(_listenerSocket);
		}

		// The socket itself stays writable while the kernel is short of memory. Asking for
		// EPOLLOUT then would wake the loop at once, over and over, so a timeout retries instead.
		const int sendRetryMs = _outbox.retryTimeoutMs();
		const bool wantListenerOut = !_canWrite && sendRetryMs < 0;
		if (wantListenerOut != _listenerOutArmed) {
			struct epoll_event lsettings;
			lsettings.data.ptr = this;
			lsettings.events = EPOLLIN | EPOLLET | (wantListenerOut ? EPOLLOUT : 0);

			if (epoll_ctl(_epollFD, EPOLL_CTL_MOD, _listenerSocket, &lsettings) < 0) {
				throw std::system_error(errno, std::generic_category(), "Failed to modify listener socket in epoll context");
			}

			_listenerOutArmed = wantListenerOut;
		}

		const bool shouldArm = _canWrite;
		if (shouldArm != _wakeupArmed) {
			struct epoll_event settings;
			settings.data.ptr = &_wakeupFD;
			settings.events = shouldArm ? EPOLLIN : 0;

			if (epoll_ctl(_epollFD, EPOLL_CTL_MOD, _wakeupFD, &settings) < 0) {
				throw std::system_error(errno, std::generic_category(), "Failed to modify eventfd in epoll context");
			}

			_wakeupArmed = shouldArm;
		}

		struct epoll_event events[64];
		// An exhausted receive budget retains the EPOLLET edge. Poll timers
		// and monitors between batches, but only sleep after draining to EAGAIN.
		int ret = epoll_wait(_epollFD, events, 64, (_canRead || ready || registrationReady) ? 0 : sendRetryMs);

		if (sendRetryMs >= 0) {
			// Retry on every wakeup: other events can come more often than the timeout.
			_canWrite = true;
		}

		if (ret < 0) {
			if (errno == EINTR) {
				continue;
			}

			throw std::system_error(errno, std::generic_category(), "Failed to wait on epoll context");
		}

		for (size_t i = 0; i < ret; ++i) {
			struct epoll_event* event = &events[i];

			if (event->data.ptr == this) {
				if (event->events & EPOLLIN) {
					_canRead = true;
				}

				if (event->events & EPOLLOUT) {
					_canWrite = true;
				}
			} else if (event->data.ptr == &profileFD) {
				eventfd_t count;
				if (eventfd_read(profileFD.fd(), &count) == 0) Call::dumpStats();
			} else if (event->data.ptr == &registrations) {
				registrationReady = true;
			} else if (event->data.ptr == &_wakeupFD) {
				_wakeupFired = true;
			} else if (event->data.ptr == &_timerFD) {
				std::unique_lock lock(_timerLock);
				uint64_t expirations = 0;

				if (read(_timerFD, &expirations, sizeof(expirations)) < 0) {
					if (errno == EAGAIN) {
						// spurious event?
						continue;
					}

					throw std::system_error(errno, std::generic_category(), "Failed to read from timerfd");
				}

				if (expirations < 1) {
					// spurious expiration?
					continue;
				}

				// Reading consumed the one-shot expiration; no deadline is armed now.
				_currentTimerDeadline = 0;

				// we're done handling the timerfd;
				// we don't need to lock anymore (and the following call might need to arm the timer again)
				lock.unlock();

				// dtape_timer_fired() calls duct-taped functions that may need to wait (briefly), so it needs to be called in a microthread
				Thread::kernelAsync(dtape_timer_fired);
			} else {
				Monitor* monitor = static_cast<Monitor*>(event->data.ptr);
				std::shared_ptr<Monitor> aliveMonitor = nullptr;

				// check whether the monitor is still valid
				_monitorsLock.lock();
				auto it = _monitors.find(monitor);
				if (it != _monitors.end()) {
					aliveMonitor = it->second;
				}
				_monitorsLock.unlock();

				// if the monitor died/was removed, ignore the event
				if (!aliveMonitor) {
					continue;
				}

				try {
					aliveMonitor->_callback(aliveMonitor, static_cast<Monitor::Event>(event->events & (EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP)));
				} catch (const std::exception& e) {
					_dropMonitorThatThrew(aliveMonitor, e.what());
				} catch (...) {
					_dropMonitorThatThrew(aliveMonitor, "not a std::exception");
				}
			}
		}

		// as our final job on this wakeup, clear the list of monitors waiting to be removed.
		// this will destroy those references, possibly causing the monitors to be deallocated.
		//
		// it's necessary to do this instead of just removing them in removeMonitor in order to
		// avoid a potential race between an existing monitor being removed in removeMonitor,
		// another being subsequently created for the same address and added to the server,
		// and an event being received for the original monitor.
		//
		// since we keep a reference to the shared_ptrs until the end of this event loop iteration,
		// there's no chance that a new monitor will be created with the same address as a monitor
		// for which an event was returned in this event loop iteration.
		if (_hasMonitorsWaitingToDie.load(std::memory_order_acquire)) {
			_monitorsLock.lock();
			_hasMonitorsWaitingToDie.store(false, std::memory_order_relaxed);
			_monitorsWaitingToDie.clear();
			_monitorsLock.unlock();
		}
	}

	// shouldn't ever be reached (exiting the main loop would be an error), but just in case
	dtape_deinit();
};

void DarlingServer::Server::monitorProcess(std::shared_ptr<Process> process) {
	// the this-capture here is safe because the Server will always out-live everything else
	std::weak_ptr<Process> weakProcess = process;
	auto monitor = std::make_shared<Monitor>(process->_pidfd, Monitor::Event::Readable | Monitor::Event::HangUp, false, false, [this, weakProcess](std::shared_ptr<Monitor> thisMonitor, Monitor::Event events) {
		removeMonitor(thisMonitor);

		auto process = weakProcess.lock();

		if (!process) {
			// the process already died...
			return;
		}

		process->notifyDead();
	});

	addMonitor(monitor);
};

DarlingServer::Server& DarlingServer::Server::sharedInstance() {
	return *sharedInstancePointer;
};

std::string DarlingServer::Server::prefix() const {
	return _prefix;
};

void DarlingServer::Server::_worker(WorkItem item) {
	if (auto thread = std::get_if<std::shared_ptr<Thread>>(&item)) {
		if (*thread) (*thread)->doWork();
	} else {
		Thread::runInline(std::get<std::function<void()>>(item));
	}
};

void DarlingServer::Server::scheduleInline(std::function<void()> work) {
	_workQueue.push(std::move(work));
};

void DarlingServer::Server::dispatchRingCall(std::shared_ptr<Thread> thread) {
	scheduleThread(std::move(thread));
}

void DarlingServer::Server::scheduleThread(std::shared_ptr<Thread> thread) {
	_workQueue.push(std::move(thread));
};

void DarlingServer::Server::addMonitor(std::shared_ptr<Monitor> monitor) {
	std::unique_lock registryLock(_monitorsLock);
	// The registry needs memory, so it comes first: nothing can fail after epoll knows the monitor.
	auto [position, added] = _monitors.emplace(monitor.get(), monitor);
	if (!added) {
		return;
	}

	std::unique_lock monitorLock(monitor->_lock);
	struct epoll_event settings{};
	settings.data.ptr = monitor.get();
	settings.events = monitor->_events;

	if (epoll_ctl(_epollFD, EPOLL_CTL_ADD, monitor->_fd->fd(), &settings) < 0) {
		int error = errno;
		_monitors.erase(position);
		throw std::system_error(error, std::generic_category(), "Failed to add descriptor to epoll context");
	}

	monitor->_server = this;
};

void DarlingServer::Server::removeMonitor(std::shared_ptr<Monitor> monitor) {
	{
		std::unique_lock registryLock(_monitorsLock);
		auto position = _monitors.find(monitor.get());
		if (position == _monitors.end()) {
			return;
		}

		std::unique_lock monitorLock(monitor->_lock);
		// The event loop can still hold a pointer to it from epoll_wait().
		_monitorsWaitingToDie.push_back(monitor);
		if (epoll_ctl(_epollFD, EPOLL_CTL_DEL, monitor->_fd->fd(), NULL) < 0) {
			int error = errno;
			_monitorsWaitingToDie.pop_back();
			throw std::system_error(error, std::generic_category(), "Failed to remove descriptor from epoll context");
		}

		_hasMonitorsWaitingToDie.store(true, std::memory_order_release);
		_monitors.erase(position);
		monitor->_server = nullptr;
	}

	// force an event loop wakeup (so the removal can be finalized as soon as possible)
	eventfd_write(_wakeupFD, 1);
};

DarlingServer::Monitor::Monitor(std::shared_ptr<FD> descriptor, Event events, bool edgeTriggered, bool oneshot, std::function<void(std::shared_ptr<Monitor>, Event)> callback):
	_fd(descriptor),
	_userEvents(events),
	_events((uint32_t)events | (oneshot ? EPOLLONESHOT : 0) | (edgeTriggered ? EPOLLET : 0)),
	_callback(callback),
	_server(nullptr)
	{};

void DarlingServer::Monitor::enable(bool edgeTriggered, bool oneshot) {
	std::unique_lock lock(_lock);

	if (!_server) {
		return;
	}

	_events = (uint32_t)_userEvents;

	if (edgeTriggered) {
		_events |= EPOLLET;
	} else {
		_events &= ~EPOLLET;
	}

	if (oneshot) {
		_events |= EPOLLONESHOT;
	} else {
		_events &= ~EPOLLONESHOT;
	}

	struct epoll_event settings;
	settings.data.ptr = this;
	settings.events = _events;

	if (epoll_ctl(_server->_epollFD, EPOLL_CTL_MOD, _fd->fd(), &settings) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to modify descriptor in epoll context");
	}
};

void DarlingServer::Monitor::setEvents(Event events, bool edgeTriggered, bool oneshot) {
	std::unique_lock lock(_lock);

	if (!_server) {
		return;
	}

	_userEvents = events;
	_events = (uint32_t)events;

	if (edgeTriggered) {
		_events |= EPOLLET;
	}

	if (oneshot) {
		_events |= EPOLLONESHOT;
	}

	struct epoll_event settings;
	settings.data.ptr = this;
	settings.events = _events;

	if (epoll_ctl(_server->_epollFD, EPOLL_CTL_MOD, _fd->fd(), &settings) < 0) {
		if (errno == ENOENT || errno == EBADF) {
			return;
		}
		throw std::system_error(errno, std::generic_category(), "Failed to modify descriptor in epoll context");
	}
};

void DarlingServer::Monitor::disable() {
	std::unique_lock lock(_lock);

	if (!_server) {
		return;
	}

	_events = 0;

	struct epoll_event settings;
	settings.data.ptr = this;
	settings.events = _events;

	if (epoll_ctl(_server->_epollFD, EPOLL_CTL_MOD, _fd->fd(), &settings) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to modify descriptor in epoll context");
	}
};

std::shared_ptr<DarlingServer::FD> DarlingServer::Monitor::fd() const {
	return _fd;
};

void DarlingServer::Server::sendMessage(Message&& message) {
	if (_outbox.trySendDirect(_listenerSocket, message)) {
		return;
	}
	_outbox.push(std::move(message));
};

void DarlingServer::Server::sendRawReply(const Address& address, const void* data, size_t size, uint64_t done) {
	if (!_outbox.hasQueuedFast()) {
		struct sockaddr_un addr = address.raw();
		struct iovec iov = { const_cast<void*>(data), size };
		struct msghdr hdr = {};
		static constexpr char emptyPath[sizeof(addr.sun_path)] = {};
		if (address.rawSize() > 0 && std::memcmp(addr.sun_path, emptyPath, sizeof(emptyPath)) != 0) {
			hdr.msg_name = &addr;
			hdr.msg_namelen = static_cast<socklen_t>(address.rawSize());
		}
		hdr.msg_iov = &iov;
		hdr.msg_iovlen = 1;

		for (;;) {
			ssize_t ret = ::sendmsg(_listenerSocket, &hdr, MSG_DONTWAIT | MSG_NOSIGNAL);
			if (ret >= 0) {
				if (done) RpcProfile::sent(done);
				return;
			}
			if (errno == EINTR) {
				continue;
			}
			if (MessageQueue::waitsAfter(errno)) {
				break;
			}
			return;
		}
	}

	Message fallback(size, 0);
	fallback.setAddress(address);
	fallback.profileReply(done);
	if (size > 0 && data != nullptr) {
		std::memcpy(fallback.data().data(), data, size);
	}
	_outbox.push(std::move(fallback));
};

void DarlingServer::Server::sendRawReplyWithFd(const Address& address, const void* data, size_t size, int fd) {
	if (fd < 0) {
		sendRawReply(address, data, size);
		return;
	}
	if (!_outbox.hasQueuedFast()) {
		struct sockaddr_un addr = address.raw();
		struct iovec iov = { const_cast<void*>(data), size };
		struct msghdr hdr = {};
		static constexpr char emptyPath[sizeof(addr.sun_path)] = {};
		if (address.rawSize() > 0 && std::memcmp(addr.sun_path, emptyPath, sizeof(emptyPath)) != 0) {
			hdr.msg_name = &addr;
			hdr.msg_namelen = static_cast<socklen_t>(address.rawSize());
		}
		hdr.msg_iov = &iov;
		hdr.msg_iovlen = 1;
		union {
			struct cmsghdr align;
			char buf[CMSG_SPACE(sizeof(int))];
		} control{};
		hdr.msg_control = control.buf;
		hdr.msg_controllen = sizeof(control.buf);
		struct cmsghdr* cmsg = CMSG_FIRSTHDR(&hdr);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int));
		std::memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));

		for (;;) {
			ssize_t ret = ::sendmsg(_listenerSocket, &hdr, MSG_DONTWAIT | MSG_NOSIGNAL);
			if (ret >= 0) {
				return;
			}
			if (errno == EINTR) {
				continue;
			}
			if (MessageQueue::waitsAfter(errno)) {
				break;
			}
			return;
		}
	}

	int dupFd = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
	if (dupFd < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to dup fd for queued reply");
	}
	Message fallback(size, 1);
	fallback.setAddress(address);
	fallback.pushDescriptor(dupFd);
	if (size > 0 && data != nullptr) {
		std::memcpy(fallback.data().data(), data, size);
	}
	_outbox.push(std::move(fallback));
};
