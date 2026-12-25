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

#define _GNU_SOURCE 1
#include <darlingserver/launch-requirement.h>
#include <signal.h>
#include <darlingserver/call.hpp>
#include <darlingserver/port-batch.h>
#include <darlingserver/server.hpp>
#include <sys/uio.h>
#include <sys/mman.h>
#include <darlingserver/mach-sq.h>
#include <cstddef>
#include <array>
#include <optional>

#include <darlingserver/logging.hpp>
#include <darlingserver/frame-trace.hpp>
#include <filesystem-identity.hpp>
#include "../xsim/fatal_frame.hpp"
#include <darlingserver/duct-tape.h>
#include <darlingserver/mach-profile.h>
#include <darlingserver/config.hpp>
#include <sys/fcntl.h>
#include <sys/syscall.h>
#include <sys/random.h>
#include <darlingserver/rpc-ring-lane.hpp>
#include <darlingserver/kernel-control.hpp>
#include <darlingserver/kqchan.hpp>
#include <darlingserver/system-config.hpp>
#include <darlingserver/platform-identity.hpp>
#include <darlingserver/iosurface.hpp>
#include <darlingserver/code-signing.hpp>
#include <darlingserver/trust-store.hpp>
#include <darling-config.h>
#include <kern/cs_blobs.h>
#include <limits.h>
#include <list>
#include <map>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <pthread.h>
#include <vector>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>
#include <cerrno>
#include <ctime>
#include <cstring>
#include <iterator>
#include <mutex>
#include <sys/stat.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include "../xsim/attribute_watches.hpp"
#include "../xsim/executable_boothash.hpp"
#include <openssl/hmac.h>
#include <openssl/rand.h>

static DarlingServer::Log callLog("calls");

DarlingServer::Log DarlingServer::Call::rpcReplyLog("replies");

namespace {
Xsim::FilesystemIdentity filesystemRegistry;

inline int xsimTranslateFilesystemErrno(int error) {
	// This registry returns Linux errors; the RPC wire uses Darwin errno.
	if (error == ESTALE) return 70;
	if (error == EOPNOTSUPP) return 45;
	if (error == EOVERFLOW) return 84;
	if (error == ENOTCONN) return 57;
	if (error == ECONNABORTED) return 53;
	if (error == ECONNRESET) return 54;
	if (error == ETIMEDOUT) return 60;
	if (error == EAGAIN) return 35;
	if (error == ENAMETOOLONG) return 63;
	if (error == ELOOP) return 62;
	if (error == ENOSYS) return 78;
	if (error == EMFILE) return 23;
	return error;
}
}

namespace {

constexpr uint32_t XSIM_DSERVER_CALLNUM_ADDFILESIGS = 0x5853000AU;
constexpr uint32_t XSIM_DSERVER_CALLNUM_PROC_VERIFY_ID = 0x5853000BU;
constexpr uint32_t XSIM_DSERVER_CALLNUM_REGISTER_BACKING_FD = 0x5853000CU;
constexpr uint32_t XSIM_DSERVER_CALLNUM_UNTRACK_NAMED = 0x5853000DU;
constexpr uint32_t XSIM_DSERVER_CALLNUM_MAP_NAMED = 0x5853000EU;
constexpr uint32_t XSIM_DSERVER_CALLNUM_MAKE_NAMED_COPY = 0x5853000FU;
constexpr uint32_t XSIM_DSERVER_CALLNUM_REGISTER_COPY_ARENA = 0x58530010U;
constexpr uint32_t XSIM_DSERVER_CALLNUM_OPEN_COPY_ARENA = 0x58530011U;
constexpr uint32_t XSIM_DSERVER_CALLNUM_RELEASE_COPY_SLOTS = 0x58530012U;
constexpr uint32_t XSIM_MAP_NAMED_FLAG_ARENA_OK = 0x10000000U;
constexpr size_t XSIM_MAX_PIGGYBACK_RELEASES = 32U;
constexpr uint32_t XSIM_F_ADDFILESIGS = 83U;
constexpr uint32_t XSIM_F_ADDFILESIGS_RETURN = 97U;
constexpr size_t XSIM_FILESIG_CACHE_MAX = 256;

constexpr size_t XSIM_CALL_STAT_LOW_LIMIT = 512;
constexpr size_t XSIM_CALL_STAT_XSIM_BASE = XSIM_CALL_STAT_LOW_LIMIT;
constexpr size_t XSIM_CALL_STAT_XSIM_COUNT = 32;
constexpr size_t XSIM_CALL_STAT_S2C_SLOT = XSIM_CALL_STAT_XSIM_BASE + XSIM_CALL_STAT_XSIM_COUNT;
constexpr size_t XSIM_CALL_STAT_PUSH_REPLY_SLOT = XSIM_CALL_STAT_S2C_SLOT + 1;
constexpr size_t XSIM_CALL_STAT_OTHER_SLOT = XSIM_CALL_STAT_PUSH_REPLY_SLOT + 1;
constexpr size_t XSIM_CALL_STAT_SLOTS = XSIM_CALL_STAT_OTHER_SLOT + 1;
constexpr size_t XSIM_CALL_STAT_PID_SLOTS = 1024;
constexpr size_t XSIM_CALL_STAT_MIG_SLOTS = 256;
constexpr uint64_t XSIM_CALL_STAT_DUMP_INTERVAL_NS = 2000000000ULL;

inline uint64_t xsimCallStatNowNs() {
	struct timespec ts{};
	::clock_gettime(CLOCK_MONOTONIC, &ts);
	return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

inline size_t callStatSlot(uint32_t callnum) {
	const uint32_t masked = callnum & 0x7fffffffU;
	if (masked < XSIM_CALL_STAT_LOW_LIMIT) {
		return masked;
	}
	if (callnum >= 0x58530001U && callnum < 0x58530001U + XSIM_CALL_STAT_XSIM_COUNT) {
		return XSIM_CALL_STAT_XSIM_BASE + (callnum - 0x58530001U);
	}
	if (callnum == dserver_callnum_s2c) {
		return XSIM_CALL_STAT_S2C_SLOT;
	}
	if (callnum == dserver_callnum_push_reply) {
		return XSIM_CALL_STAT_PUSH_REPLY_SLOT;
	}
	return XSIM_CALL_STAT_OTHER_SLOT;
}

void dumpCallStats();

struct PidStatSlot {
	std::atomic<int32_t> linux_pid{0};
	std::atomic<int32_t> darwin_pid{0};
	std::atomic<uint64_t> count{0};
	std::atomic<uint64_t> total_ns{0};
};

struct MigStatSlot {
	std::atomic<int32_t> msgh_id{0};
	std::atomic<uint64_t> count{0};
	std::atomic<uint64_t> total_ns{0};
};

struct xsim_call_stats_t {
	bool enabled = false;
	std::string output_path;
	std::atomic<uint64_t> total{0};
	std::atomic<uint64_t> counts[XSIM_CALL_STAT_SLOTS]{};
	std::atomic<uint32_t> raw_callnums[XSIM_CALL_STAT_SLOTS]{};
	std::atomic<uint64_t> exec_counts[XSIM_CALL_STAT_SLOTS]{};
	std::atomic<uint64_t> total_ns[XSIM_CALL_STAT_SLOTS]{};
	std::atomic<uint64_t> inline_counts[XSIM_CALL_STAT_SLOTS]{};
	std::atomic<uint64_t> fiber_counts[XSIM_CALL_STAT_SLOTS]{};
	std::atomic<uint64_t> kernel_async_count{0};
	std::atomic<uint64_t> kernel_async_ns{0};
	std::atomic<uint64_t> fiber_resume_count{0};
	std::atomic<uint64_t> fiber_resume_ns{0};
	std::atomic<uint64_t> inline_mach_eligible{0};
	std::atomic<uint64_t> inline_mach_send_hits{0};
	std::atomic<uint64_t> inline_mach_recv_hits{0};
	std::atomic<uint64_t> inline_mach_recv_flushes{0};
	std::atomic<uint64_t> last_dump_ns{0};
	PidStatSlot pid_slots[XSIM_CALL_STAT_PID_SLOTS]{};
	MigStatSlot mig_slots[XSIM_CALL_STAT_MIG_SLOTS]{};
	std::atomic<uint64_t> mach[DTAPE_MACH_BUCKETS]{};
	std::atomic<uint64_t> phase_counts[6]{};
	std::atomic<uint64_t> phase_ns[6]{};
	std::unordered_map<int32_t, std::string> comm_cache;
	std::mutex write_mutex;

	xsim_call_stats_t() {
		const char* path = std::getenv("XSIM_DSERVER_CALL_STATS");
		if (path != nullptr && path[0] != '\0') {
			enabled = true;
			output_path = path;
			last_dump_ns.store(xsimCallStatNowNs(), std::memory_order_relaxed);
			std::atexit(dumpCallStats);
		}
	}
};

xsim_call_stats_t& getCallStats() {
	static xsim_call_stats_t stats;
	return stats;
}

std::string sanitizeJsonString(const std::string& input) {
	std::string out;
	out.reserve(input.size());
	for (unsigned char c : input) {
		if (c == '"' || c == '\\') {
			out.push_back('_');
		} else if (c >= 0x20U && c < 0x7fU) {
			out.push_back(static_cast<char>(c));
		} else if (c == '\t' || c == ' ') {
			out.push_back(' ');
		}
	}
	return out;
}

std::string readPidLabel(int32_t linuxPid, std::unordered_map<int32_t, std::string>& cache) {
	if (linuxPid < 0) {
		return "kernel_async";
	}
	if (linuxPid == 0) {
		return "unknown";
	}
	auto cachedIt = cache.find(linuxPid);
	if (cachedIt != cache.end() && cachedIt->second != "mldr" && cachedIt->second != "exited") {
		return cachedIt->second;
	}
	std::string cmdline;
	{
		std::ifstream cmdFile("/proc/" + std::to_string(linuxPid) + "/cmdline", std::ios::binary);
		if (cmdFile.is_open()) {
			std::string raw((std::istreambuf_iterator<char>(cmdFile)), std::istreambuf_iterator<char>());
			for (char& ch : raw) {
				if (ch == '\0') {
					ch = ' ';
				}
			}
			while (!raw.empty() && raw.back() == ' ') {
				raw.pop_back();
			}
			if (raw.size() > 140) {
				raw = raw.substr(raw.size() - 140);
			}
			cmdline = sanitizeJsonString(raw);
		}
	}
	std::string comm;
	{
		std::ifstream commFile("/proc/" + std::to_string(linuxPid) + "/comm");
		if (commFile.is_open()) {
			std::getline(commFile, comm);
			comm = sanitizeJsonString(comm);
		}
	}
	std::string label;
	if (!cmdline.empty() && !comm.empty() && cmdline.find(comm) == std::string::npos) {
		label = comm + " [" + cmdline + "]";
	} else if (!cmdline.empty()) {
		label = cmdline;
	} else if (!comm.empty()) {
		label = comm;
	}
	if (!label.empty()) {
		cache[linuxPid] = label;
		return label;
	}
	auto it = cache.find(linuxPid);
	if (it != cache.end()) {
		return it->second;
	}
	return "exited";
}

const char* callStatName(uint32_t raw) {
	if (raw == XSIM_DSERVER_CALLNUM_ADDFILESIGS) {
		return "XSIM_DSERVER_CALLNUM_ADDFILESIGS";
	}
	if (raw == XSIM_DSERVER_CALLNUM_PROC_VERIFY_ID) {
		return "XSIM_DSERVER_CALLNUM_PROC_VERIFY_ID";
	}
	if (raw == XSIM_DSERVER_CALLNUM_REGISTER_BACKING_FD) {
		return "XSIM_DSERVER_CALLNUM_REGISTER_BACKING_FD";
	}
	if (raw == XSIM_DSERVER_CALLNUM_UNTRACK_NAMED) {
		return "XSIM_DSERVER_CALLNUM_UNTRACK_NAMED";
	}
	if (raw == XSIM_DSERVER_CALLNUM_MAP_NAMED) {
		return "XSIM_DSERVER_CALLNUM_MAP_NAMED";
	}
	if (raw == XSIM_DSERVER_CALLNUM_MAKE_NAMED_COPY) {
		return "XSIM_DSERVER_CALLNUM_MAKE_NAMED_COPY";
	}
	if (raw == XSIM_DSERVER_CALLNUM_REGISTER_COPY_ARENA) {
		return "XSIM_DSERVER_CALLNUM_REGISTER_COPY_ARENA";
	}
	if (raw == XSIM_DSERVER_CALLNUM_OPEN_COPY_ARENA) {
		return "XSIM_DSERVER_CALLNUM_OPEN_COPY_ARENA";
	}
	if (raw == XSIM_DSERVER_CALLNUM_MACH_PORT_DEALLOCATE_BATCH)
		return "XSIM_DSERVER_CALLNUM_MACH_PORT_DEALLOCATE_BATCH";
	if (raw == XSIM_DSERVER_CALLNUM_RELEASE_COPY_SLOTS) {
		return "XSIM_DSERVER_CALLNUM_RELEASE_COPY_SLOTS";
	}
	if (raw == dserver_callnum_invalid) {
		return "other";
	}
	const char* name = dserver_callnum_to_string(static_cast<dserver_callnum_t>(raw));
	return (name != nullptr && name[0] != '\0') ? name : "unknown";
}

void dumpCallStats() {
	auto& stats = getCallStats();
	if (!stats.enabled || stats.output_path.empty()) {
		return;
	}
	std::lock_guard<std::mutex> lock(stats.write_mutex);
	uint32_t latched;
	uint64_t synthesized;
	dtape_sq_stats(&latched, &synthesized);
	struct StatEntry {
		uint32_t raw;
		uint64_t count;
		uint64_t exec_count;
		uint64_t total_ns;
		uint64_t inline_count;
		uint64_t fiber_count;
	};
	std::vector<StatEntry> entries;
	entries.reserve(64);
	for (size_t i = 0; i < XSIM_CALL_STAT_OTHER_SLOT; ++i) {
		uint64_t count = stats.counts[i].load(std::memory_order_relaxed);
		uint64_t execCount = stats.exec_counts[i].load(std::memory_order_relaxed);
		uint64_t totalNs = stats.total_ns[i].load(std::memory_order_relaxed);
		if (count == 0 && execCount == 0 && totalNs == 0) {
			continue;
		}
		uint32_t raw = stats.raw_callnums[i].load(std::memory_order_relaxed);
		entries.push_back(StatEntry{
			raw,
			count,
			execCount,
			totalNs,
			stats.inline_counts[i].load(std::memory_order_relaxed),
			stats.fiber_counts[i].load(std::memory_order_relaxed),
		});
	}
	std::sort(entries.begin(), entries.end(), [](const StatEntry& a, const StatEntry& b) {
		if (a.total_ns != b.total_ns) {
			return a.total_ns > b.total_ns;
		}
		if (a.count != b.count) {
			return a.count > b.count;
		}
		return a.raw < b.raw;
	});
	struct PidEntry {
		int32_t linux_pid;
		int32_t darwin_pid;
		uint64_t count;
		uint64_t total_ns;
		std::string comm;
	};
	std::vector<PidEntry> pidEntries;
	pidEntries.reserve(128);
	for (size_t i = 0; i < XSIM_CALL_STAT_PID_SLOTS; ++i) {
		int32_t lpid = stats.pid_slots[i].linux_pid.load(std::memory_order_acquire);
		if (lpid == 0) {
			continue;
		}
		uint64_t cnt = stats.pid_slots[i].count.load(std::memory_order_relaxed);
		uint64_t ns = stats.pid_slots[i].total_ns.load(std::memory_order_relaxed);
		if (cnt == 0 && ns == 0) {
			continue;
		}
		int32_t dpid = stats.pid_slots[i].darwin_pid.load(std::memory_order_relaxed);
		pidEntries.push_back(PidEntry{
			lpid,
			dpid,
			cnt,
			ns,
			std::string(),
		});
	}
	std::sort(pidEntries.begin(), pidEntries.end(), [](const PidEntry& a, const PidEntry& b) {
		if (a.total_ns != b.total_ns) {
			return a.total_ns > b.total_ns;
		}
		if (a.count != b.count) {
			return a.count > b.count;
		}
		return a.linux_pid < b.linux_pid;
	});
	if (pidEntries.size() > 40) {
		pidEntries.resize(40);
	}
	for (auto& p : pidEntries) {
		p.comm = readPidLabel(p.linux_pid, stats.comm_cache);
	}
	struct MigEntry {
		int32_t msgh_id;
		uint64_t count;
		uint64_t total_ns;
	};
	std::vector<MigEntry> migEntries;
	migEntries.reserve(64);
	for (size_t i = 0; i < XSIM_CALL_STAT_MIG_SLOTS; ++i) {
		int32_t mid = stats.mig_slots[i].msgh_id.load(std::memory_order_acquire);
		if (mid == 0) {
			continue;
		}
		uint64_t cnt = stats.mig_slots[i].count.load(std::memory_order_relaxed);
		uint64_t ns = stats.mig_slots[i].total_ns.load(std::memory_order_relaxed);
		if (cnt == 0 && ns == 0) {
			continue;
		}
		migEntries.push_back(MigEntry{mid, cnt, ns});
	}
	std::sort(migEntries.begin(), migEntries.end(), [](const MigEntry& a, const MigEntry& b) {
		if (a.total_ns != b.total_ns) {
			return a.total_ns > b.total_ns;
		}
		if (a.count != b.count) {
			return a.count > b.count;
		}
		return a.msgh_id < b.msgh_id;
	});
	if (migEntries.size() > 30) {
		migEntries.resize(30);
	}
	const uint64_t total = stats.total.load(std::memory_order_relaxed);
	const uint64_t other = stats.counts[XSIM_CALL_STAT_OTHER_SLOT].load(std::memory_order_relaxed);
	const uint64_t kernelAsyncCount = stats.kernel_async_count.load(std::memory_order_relaxed);
	const uint64_t kernelAsyncNs = stats.kernel_async_ns.load(std::memory_order_relaxed);
	const uint64_t fiberResumeCount = stats.fiber_resume_count.load(std::memory_order_relaxed);
	const uint64_t fiberResumeNs = stats.fiber_resume_ns.load(std::memory_order_relaxed);
	const std::string tmpPath = stats.output_path + ".tmp";
	std::ofstream out(tmpPath, std::ios::out | std::ios::trunc);
	if (!out.is_open()) {
		return;
	}
	out << "{\n  \"total\": " << total
	    << ",\n  \"other\": " << other
	    << ",\n  \"kernel_async\": {\"count\": " << kernelAsyncCount << ", \"total_ns\": " << kernelAsyncNs << "}"
	    << ",\n  \"fiber_resumes\": {\"count\": " << fiberResumeCount << ", \"total_ns\": " << fiberResumeNs << "}"
	    << ",\n  \"thread_state\": {\"dirty_latch\": " << latched << ", \"synthesized_hits\": " << synthesized << "}"
	    << ",\n  \"mach_msg_inline\": {\"eligible\": " << stats.inline_mach_eligible.load(std::memory_order_relaxed)
	    << ", \"send_hits\": " << stats.inline_mach_send_hits.load(std::memory_order_relaxed)
	    << ", \"recv_hits\": " << stats.inline_mach_recv_hits.load(std::memory_order_relaxed)
	    << ", \"recv_flushes\": " << stats.inline_mach_recv_flushes.load(std::memory_order_relaxed) << "}"
	    << ",\n  \"calls\": [\n";
	for (size_t i = 0; i < entries.size(); ++i) {
		const auto& e = entries[i];
		out << "    {\"number\": \"0x" << std::hex << e.raw << std::dec
		    << "\", \"raw\": " << e.raw
		    << ", \"name\": \"" << callStatName(e.raw)
		    << "\", \"count\": " << e.count
		    << ", \"exec_count\": " << e.exec_count
		    << ", \"total_ns\": " << e.total_ns
		    << ", \"inline_count\": " << e.inline_count
		    << ", \"fiber_count\": " << e.fiber_count << "}";
		if (i + 1 < entries.size()) {
			out << ",";
		}
		out << "\n";
	}
	out << "  ],\n  \"top_pids\": [\n";
	for (size_t i = 0; i < pidEntries.size(); ++i) {
		const auto& p = pidEntries[i];
		out << "    {\"linux_pid\": " << p.linux_pid
		    << ", \"darwin_pid\": " << p.darwin_pid
		    << ", \"comm\": \"" << p.comm
		    << "\", \"count\": " << p.count
		    << ", \"total_ns\": " << p.total_ns << "}";
		if (i + 1 < pidEntries.size()) {
			out << ",";
		}
		out << "\n";
	}
	out << "  ],\n  \"top_mig\": [\n";
	for (size_t i = 0; i < migEntries.size(); ++i) {
		const auto& m = migEntries[i];
		out << "    {\"msgh_id\": " << m.msgh_id
		    << ", \"count\": " << m.count
		    << ", \"total_ns\": " << m.total_ns << "}";
		if (i + 1 < migEntries.size()) {
			out << ",";
		}
		out << "\n";
	}
	static constexpr const char* kPhaseNames[6] = {
		"consume", "catalog_bind", "adhoc_bind", "startup_inspect", "prewarm_hash", "commit_lock_wait"
	};
	out << "  ],\n  \"phase_stats\": {\n";
	for (size_t i = 0; i < 6; ++i) {
		out << "    \"" << kPhaseNames[i] << "\": {\"count\": "
		    << stats.phase_counts[i].load(std::memory_order_relaxed)
		    << ", \"total_ns\": " << stats.phase_ns[i].load(std::memory_order_relaxed) << "}";
		if (i + 1 < 6) {
			out << ",";
		}
		out << "\n";
	}
	static constexpr const char* stages[] = {
		"receive_decode", "decode_publish", "publish_worker_start", "worker_start_handler_done", "handler_done_reply_send"
	};
	out << "  },\n  \"rpc_stages\": {";
	for (size_t i = 0; i < std::size(stages); ++i) {
		const auto& stage = DarlingServer::RpcProfile::stages[i];
		out << (i ? ", " : "") << "\"" << stages[i] << "\": {\"count\": "
		    << stage.count.load(std::memory_order_relaxed) << ", \"total_ns\": "
		    << stage.ns.load(std::memory_order_relaxed) << "}";
	}
	static constexpr const char* buckets[] = {
		"total", "empty_receive_timeout_zero", "simple_copy_send", "immediate_receive", "combined", "complex", "kernel"
	};
	static_assert(std::size(buckets) == DTAPE_MACH_BUCKETS);
	out << "},\n  \"mach_msg_overwrite\": {";
	uint64_t classified = 0;
	for (size_t i = 1; i < std::size(buckets); ++i) {
		auto count = stats.mach[i].load(std::memory_order_relaxed);
		classified += count;
		out << "\"" << buckets[i] << "\": " << count << ", ";
	}
	const auto traps = stats.mach[DTAPE_MACH_TOTAL].load(std::memory_order_relaxed);
	out << "\"total\": " << traps << ", \"other\": " << (traps > classified ? traps - classified : 0) << "}\n}\n";
	out.close();
	if (!out.good()) {
		return;
	}
	::chmod(tmpPath.c_str(), 0644);
	::rename(tmpPath.c_str(), stats.output_path.c_str());
}

inline void recordCallStat(uint32_t callnum) {
	auto& stats = getCallStats();
	if (__builtin_expect(!stats.enabled, 1)) {
		return;
	}
	size_t slot = callStatSlot(callnum);
	if (slot != XSIM_CALL_STAT_OTHER_SLOT && stats.raw_callnums[slot].load(std::memory_order_relaxed) == 0) {
		stats.raw_callnums[slot].store(callnum, std::memory_order_relaxed);
	}
	stats.counts[slot].fetch_add(1, std::memory_order_relaxed);
	const uint64_t total = stats.total.fetch_add(1, std::memory_order_relaxed) + 1;
	if ((total % 200000U) == 0) {
		stats.last_dump_ns.store(xsimCallStatNowNs(), std::memory_order_relaxed);
		dumpCallStats();
	} else if ((total & 4095U) == 0) {
		uint64_t nowNs = xsimCallStatNowNs();
		uint64_t prevNs = stats.last_dump_ns.load(std::memory_order_relaxed);
		if (nowNs >= prevNs && (nowNs - prevNs) >= XSIM_CALL_STAT_DUMP_INTERVAL_NS) {
			if (stats.last_dump_ns.compare_exchange_strong(prevNs, nowNs, std::memory_order_relaxed)) {
				dumpCallStats();
			}
		}
	}
}

struct xsim_addfilesigs_req_t {
	uint32_t number;
	int32_t pid;
	int32_t tid;
	uint32_t architecture;
	uint32_t cmd;
	int32_t fd_index;
	int64_t file_start;
	uint64_t blob_start;
	uint64_t blob_size;
};

struct xsim_addfilesigs_reply_t {
	uint32_t number;
	int32_t code;
	int64_t out_file_start;
};

static_assert(sizeof(dserver_rpc_callhdr_t) == 16, "unexpected dserver_rpc_callhdr_t size");
static_assert(sizeof(xsim_addfilesigs_req_t) == 48, "unexpected xsim_addfilesigs_req_t size");
static_assert(sizeof(xsim_addfilesigs_reply_t) == 16, "unexpected xsim_addfilesigs_reply_t size");

struct FileSigCacheKey {
	uint64_t dev;
	uint64_t ino;
	int64_t size;
	int64_t mtime_sec;
	int64_t mtime_nsec;
	int64_t ctime_sec;
	int64_t ctime_nsec;
	int64_t file_start;
	uint64_t blob_start;
	uint64_t blob_size;
	uint32_t architecture; // decides which hash pages are accepted

	bool operator==(const FileSigCacheKey& o) const {
		return dev == o.dev && ino == o.ino && size == o.size &&
		       mtime_sec == o.mtime_sec && mtime_nsec == o.mtime_nsec &&
		       ctime_sec == o.ctime_sec && ctime_nsec == o.ctime_nsec &&
		       file_start == o.file_start && blob_start == o.blob_start &&
		       blob_size == o.blob_size && architecture == o.architecture;
	}
};

struct FileSigCacheKeyHash {
	size_t operator()(const FileSigCacheKey& k) const {
		uint64_t h = 0x9e3779b97f4a7c15ULL;
		auto mix = [&](uint64_t v) {
			h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
		};
		mix(k.dev);
		mix(k.ino);
		mix(static_cast<uint64_t>(k.size));
		mix(static_cast<uint64_t>(k.mtime_sec));
		mix(static_cast<uint64_t>(k.mtime_nsec));
		mix(static_cast<uint64_t>(k.ctime_sec));
		mix(static_cast<uint64_t>(k.ctime_nsec));
		mix(static_cast<uint64_t>(k.file_start));
		mix(k.blob_start);
		mix(k.blob_size);
		mix(k.architecture);
		return static_cast<size_t>(h);
	}
};

struct FileSigCacheEntry {
	int32_t code;
	int64_t out_file_start;
	uint64_t last_used;
};

std::mutex g_fileSigCacheMutex;
std::unordered_map<FileSigCacheKey, FileSigCacheEntry, FileSigCacheKeyHash> g_fileSigCache;
uint64_t g_fileSigCacheSeq = 0;

FileSigCacheKey makeFileSigKey(const struct stat& st, const xsim_addfilesigs_req_t& req) {
	return FileSigCacheKey{
		static_cast<uint64_t>(st.st_dev),
		static_cast<uint64_t>(st.st_ino),
		static_cast<int64_t>(st.st_size),
		static_cast<int64_t>(st.st_mtim.tv_sec),
		static_cast<int64_t>(st.st_mtim.tv_nsec),
		static_cast<int64_t>(st.st_ctim.tv_sec),
		static_cast<int64_t>(st.st_ctim.tv_nsec),
		req.file_start,
		req.blob_start,
		req.blob_size,
		req.architecture,
	};
}

long xsim_linux_pread_cb(void* ctx, void* buf, int length, int64_t offset) {
	if (!ctx || (!buf && length > 0) || length < 0 || offset < 0) {
		return -22;
	}
	int fd = *static_cast<const int*>(ctx);
	uint8_t* dst = static_cast<uint8_t*>(buf);
	int remaining = length;
	int64_t cur = offset;
	while (remaining > 0) {
		ssize_t n = ::pread(fd, dst, static_cast<size_t>(remaining), static_cast<off_t>(cur));
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -static_cast<long>(errno);
		}
		if (n == 0) {
			break;
		}
		dst += n;
		cur += n;
		remaining -= static_cast<int>(n);
	}
	return static_cast<long>(length - remaining);
}

template<typename Job, typename RunFn, typename CleanupFn>
class BoundedWorkerPool {
public:
	BoundedWorkerPool(size_t workerCount, const char* threadName, RunFn runFn, CleanupFn cleanupFn)
		: _runFn(std::move(runFn)), _cleanupFn(std::move(cleanupFn)) {
		_workers.reserve(workerCount);
		for (size_t i = 0; i < workerCount; ++i) {
			_workers.emplace_back([this, threadName]() { workerLoop(threadName); });
		}
	}

	~BoundedWorkerPool() {
		{
			std::lock_guard<std::mutex> lock(_mu);
			_stopping = true;
		}
		_cv.notify_all();
		for (auto& w : _workers) {
			if (w.joinable()) {
				w.join();
			}
		}
		std::lock_guard<std::mutex> lock(_mu);
		while (!_queue.empty()) {
			_cleanupFn(_queue.front());
			_queue.pop_front();
		}
	}

	void enqueue(Job&& job) {
		{
			std::lock_guard<std::mutex> lock(_mu);
			if (_stopping) {
				_cleanupFn(job);
				return;
			}
			_queue.push_back(std::move(job));
		}
		_cv.notify_one();
	}

private:
	void workerLoop(const char* threadName) {
		::pthread_setname_np(::pthread_self(), threadName);
		for (;;) {
			Job job;
			{
				std::unique_lock<std::mutex> lock(_mu);
				_cv.wait(lock, [this]() { return _stopping || !_queue.empty(); });
				if (_stopping && _queue.empty()) {
					return;
				}
				job = std::move(_queue.front());
				_queue.pop_front();
			}
			_runFn(std::move(job));
		}
	}

	RunFn _runFn;
	CleanupFn _cleanupFn;
	std::mutex _mu;
	std::condition_variable _cv;
	std::deque<Job> _queue;
	std::vector<std::thread> _workers;
	bool _stopping = false;
};

struct AddFileSigsJob {
	int fd = -1;
	DarlingServer::Address replyAddr;
	xsim_addfilesigs_req_t req{};
	bool hasStat = false;
	struct stat st{};
};

void sendAddFileSigsReply(const DarlingServer::Address& replyAddr, int32_t code, int64_t outFileStart) {
	xsim_addfilesigs_reply_t payload{
		XSIM_DSERVER_CALLNUM_ADDFILESIGS,
		code,
		outFileStart,
	};
	DarlingServer::Server::sharedInstance().sendRawReply(replyAddr, &payload, sizeof(payload));
}

auto& getAddFileSigsPool() {
	static BoundedWorkerPool<AddFileSigsJob, void(*)(AddFileSigsJob&&), void(*)(AddFileSigsJob&)> pool(
		4,
		"xsim-filesig",
		[](AddFileSigsJob&& job) {
			struct xsim_file_signature sig{
				job.req.file_start,
				static_cast<uintptr_t>(job.req.blob_start),
				static_cast<size_t>(job.req.blob_size),
			};
			struct xsim_signature_info info{};
			const unsigned pageShift = job.req.architecture == dserver_rpc_architecture_arm64 ?
				XSIM_PAGE_SHIFT_ARM64 : XSIM_PAGE_SHIFT_X86_64;
			long rc = xsim_validate_file_signature(xsim_linux_pread_cb, &job.fd, &sig, pageShift, &info);
			if (job.req.cmd == XSIM_F_ADDFILESIGS_RETURN && rc == 0 && job.hasStat && S_ISREG(job.st.st_mode)) {
				FileSigCacheKey key = makeFileSigKey(job.st, job.req);
				std::lock_guard<std::mutex> lock(g_fileSigCacheMutex);
				if (g_fileSigCache.size() >= XSIM_FILESIG_CACHE_MAX && g_fileSigCache.find(key) == g_fileSigCache.end()) {
					auto oldest = g_fileSigCache.begin();
					for (auto it = std::next(oldest); it != g_fileSigCache.end(); ++it) {
						if (it->second.last_used < oldest->second.last_used) {
							oldest = it;
						}
					}
					g_fileSigCache.erase(oldest);
				}
				g_fileSigCache[key] = FileSigCacheEntry{
					0,
					static_cast<int64_t>(info.end_offset),
					++g_fileSigCacheSeq,
				};
			}
			::close(job.fd);
			if (callLog.isEnabled(DarlingServer::Log::Type::Debug)) {
				callLog.debug() << "XSIM_ADDFILESIGS hit=0 cmd=" << job.req.cmd << " rc=" << rc
				                << " blob_size=" << job.req.blob_size << callLog.endLog;
			}
			sendAddFileSigsReply(job.replyAddr, static_cast<int32_t>(rc),
			                     rc == 0 ? static_cast<int64_t>(info.end_offset) : 0);
		},
		[](AddFileSigsJob& job) {
			if (job.fd >= 0) {
				::close(job.fd);
				job.fd = -1;
			}
		});
	return pool;
}

void handleAddFileSigsCall(DarlingServer::Message&& requestMessage) {
	DarlingServer::Address replyAddr = requestMessage.address();
	if (requestMessage.data().size() != sizeof(xsim_addfilesigs_req_t)) {
		sendAddFileSigsReply(replyAddr, -22, 0);
		return;
	}
	xsim_addfilesigs_req_t req{};
	std::memcpy(&req, requestMessage.data().data(), sizeof(req));
	if (req.fd_index != 0 ||
	    (req.cmd != XSIM_F_ADDFILESIGS_RETURN && req.cmd != XSIM_F_ADDFILESIGS) ||
	    requestMessage.descriptorCount() != 1) {
		sendAddFileSigsReply(replyAddr, -22, 0);
		return;
	}
	int fd = requestMessage.extractDescriptorAtIndex(0);
	if (fd < 0) {
		sendAddFileSigsReply(replyAddr, -9, 0);
		return;
	}

	struct stat st{};
	bool hasStat = (::fstat(fd, &st) == 0);
	if (req.cmd == XSIM_F_ADDFILESIGS_RETURN && hasStat && S_ISREG(st.st_mode)) {
		FileSigCacheKey key = makeFileSigKey(st, req);
		std::lock_guard<std::mutex> lock(g_fileSigCacheMutex);
		auto it = g_fileSigCache.find(key);
		if (it != g_fileSigCache.end()) {
			it->second.last_used = ++g_fileSigCacheSeq;
			int64_t cachedEnd = it->second.out_file_start;
			::close(fd);
			if (callLog.isEnabled(DarlingServer::Log::Type::Debug)) {
				callLog.debug() << "XSIM_ADDFILESIGS hit=1 cmd=97 ino=" << st.st_ino
				                << " blob_size=" << req.blob_size << callLog.endLog;
			}
			sendAddFileSigsReply(replyAddr, 0, cachedEnd);
			return;
		}
	}

	AddFileSigsJob job;
	job.fd = fd;
	job.replyAddr = replyAddr;
	job.req = req;
	job.hasStat = hasStat;
	job.st = st;
	getAddFileSigsPool().enqueue(std::move(job));
}

struct xsim_proc_verify_id_req_t {
	uint32_t number;
	int32_t pid;
	int32_t tid;
	uint32_t architecture;
	int32_t target_pid;
	uint32_t flags;
	uint64_t ext_id;
};

struct xsim_proc_verify_id_reply_t {
	uint32_t number;
	int32_t code;
};

static_assert(sizeof(xsim_proc_verify_id_req_t) == 32, "unexpected xsim_proc_verify_id_req_t size");
static_assert(sizeof(xsim_proc_verify_id_reply_t) == 8, "unexpected xsim_proc_verify_id_reply_t size");

void sendProcVerifyIdReply(const DarlingServer::Address& replyAddr, int32_t code) {
	xsim_proc_verify_id_reply_t payload{
		XSIM_DSERVER_CALLNUM_PROC_VERIFY_ID,
		code,
	};
	DarlingServer::Server::sharedInstance().sendRawReply(replyAddr, &payload, sizeof(payload));
}

void handleProcVerifyIdCall(DarlingServer::Message&& requestMessage) {
	DarlingServer::Address replyAddr = requestMessage.address();
	if (requestMessage.data().size() != sizeof(xsim_proc_verify_id_req_t) ||
	    requestMessage.descriptorCount() != 0) {
		sendProcVerifyIdReply(replyAddr, -22);
		return;
	}
	xsim_proc_verify_id_req_t req{};
	std::memcpy(&req, requestMessage.data().data(), sizeof(req));
	if ((req.flags & ~0x3u) != 0 || (req.flags & 0x3u) == 0x3u) {
		sendProcVerifyIdReply(replyAddr, -22);
		return;
	}
	if (req.target_pid <= 0) {
		sendProcVerifyIdReply(replyAddr, -3);
		return;
	}
	auto found = DarlingServer::processRegistry().lookupEntryByNSID(req.target_pid);
	if (!found) {
		sendProcVerifyIdReply(replyAddr, -3);
		return;
	}
	int rc = (*found)->verifyExtendedId(req.flags, req.ext_id, true);
	if (rc != -11) {
		sendProcVerifyIdReply(replyAddr, rc);
		return;
	}
	auto target = *found;
	std::thread([target, replyAddr, flags = req.flags, extId = req.ext_id]() {
		sendProcVerifyIdReply(replyAddr, target->verifyExtendedId(flags, extId, false));
	}).detach();
}

struct xsim_register_backing_fd_req_t {
	uint32_t number;
	int32_t pid;
	int32_t tid;
	uint32_t architecture;
	uint64_t address;
	uint64_t size;
	uint32_t flags;
	int32_t fd_index;
};

struct xsim_untrack_named_req_t {
	uint32_t number;
	int32_t pid;
	int32_t tid;
	uint32_t architecture;
	uint64_t address;
	uint64_t size;
};

struct xsim_vm_fast_reply_t {
	uint32_t number;
	int32_t code;
};

static_assert(sizeof(xsim_register_backing_fd_req_t) == 40, "unexpected xsim_register_backing_fd_req_t size");
static_assert(sizeof(xsim_untrack_named_req_t) == 32, "unexpected xsim_untrack_named_req_t size");
static_assert(sizeof(xsim_vm_fast_reply_t) == 8, "unexpected xsim_vm_fast_reply_t size");
static_assert(sizeof(dserver_s2c_call_mmap_t) == 48, "unexpected dserver_s2c_call_mmap_t size");
static_assert(sizeof(dserver_s2c_reply_mmap_t) == 40, "unexpected dserver_s2c_reply_mmap_t size");
static_assert(sizeof(dserver_s2c_call_munmap_t) == 24, "unexpected dserver_s2c_call_munmap_t size");
static_assert(sizeof(dserver_s2c_reply_munmap_t) == 28, "unexpected dserver_s2c_reply_munmap_t size");
static_assert(sizeof(dserver_s2c_call_mprotect_t) == 32, "unexpected dserver_s2c_call_mprotect_t size");
static_assert(sizeof(dserver_s2c_reply_mprotect_t) == 28, "unexpected dserver_s2c_reply_mprotect_t size");
static_assert(sizeof(dserver_s2c_call_msync_t) == 32, "unexpected dserver_s2c_call_msync_t size");
static_assert(sizeof(dserver_s2c_reply_msync_t) == 28, "unexpected dserver_s2c_reply_msync_t size");

void sendVmFastReply(const DarlingServer::Address& replyAddr, uint32_t number, int32_t code) {
	xsim_vm_fast_reply_t payload{number, code};
	DarlingServer::Server::sharedInstance().sendRawReply(replyAddr, &payload, sizeof(payload));
}

class MachPortDeallocateBatch final : public DarlingServer::Call, public std::enable_shared_from_this<MachPortDeallocateBatch> {
public:
	MachPortDeallocateBatch(std::shared_ptr<DarlingServer::Thread> thread,
			DarlingServer::Address address, dserver_rpc_callhdr_t* header,
			const void* payload, size_t length)
		: Call(std::move(thread), address, header) {
		std::memcpy(&_batch, payload, length);
	}

	Number number() const override {
		return static_cast<Number>(XSIM_DSERVER_CALLNUM_MACH_PORT_DEALLOCATE_BATCH);
	}

	void processCall() override {
		sendBasicReply(dtape_mach_port_deallocate_batch(_batch.names, _batch.count));
	}

	bool tryInline() {
		if (!dtape_try_port_batch(_batch.names, _batch.count)) return false;
		sendBasicReply(0);
		return true;
	}

	void sendBasicReply(int result) override {
		dserver_rpc_replyhdr_t reply{static_cast<dserver_callnum_t>(number()), result};
		if (auto thread = _thread.lock())
			thread->pushCallReplyRaw(shared_from_this(), _replyAddress, &reply, sizeof(reply));
		else
			Call::sendReplyRaw(_replyAddress, &reply, sizeof(reply));
	}

private:
	xsim_port_batch_t _batch;
};

std::shared_ptr<DarlingServer::Call> handleMachPortDeallocateBatch(DarlingServer::Message&& message) {
	static_assert(sizeof(dserver_rpc_callhdr_t) + sizeof(xsim_port_batch_t) <= 2304);
	auto* header = reinterpret_cast<dserver_rpc_callhdr_t*>(message.data().data());
	const auto* payload = message.data().data() + sizeof(*header);
	const size_t length = message.data().size() - sizeof(*header);
	if (message.descriptorCount() || !xsim_port_batch_valid(payload, length)) {
		sendVmFastReply(message.address(), header->number, -EINVAL);
		return nullptr;
	}
	auto process = DarlingServer::processRegistry().lookupEntryByID(message.pid());
	auto thread = DarlingServer::threadRegistry().lookupEntryByNSID(header->tid);
	if (!process || !*process || (*process)->nsid() != header->pid || (*process)->isDead() ||
			!thread || !*thread || (*thread)->process() != *process) {
		sendVmFastReply(message.address(), header->number, -ESRCH);
		return nullptr;
	}
	auto call = std::make_shared<MachPortDeallocateBatch>(*thread, message.address(), header, payload, length);
	try {
		(*thread)->setPendingCall(call);
	} catch (const std::runtime_error&) {
		call->markArmingRefused();
		sendVmFastReply(message.address(), header->number, -EAGAIN);
		return nullptr;
	}
	return call;
}

void handleRegisterBackingFdCall(DarlingServer::Message&& requestMessage) {
	DarlingServer::Address replyAddr = requestMessage.address();
	if (requestMessage.data().size() != sizeof(xsim_register_backing_fd_req_t) ||
	    requestMessage.descriptorCount() != 1) {
		sendVmFastReply(replyAddr, XSIM_DSERVER_CALLNUM_REGISTER_BACKING_FD, -EINVAL);
		return;
	}
	xsim_register_backing_fd_req_t req{};
	std::memcpy(&req, requestMessage.data().data(), sizeof(req));
	if (req.fd_index != 0) {
		sendVmFastReply(replyAddr, XSIM_DSERVER_CALLNUM_REGISTER_BACKING_FD, -EINVAL);
		return;
	}
	int fd = requestMessage.extractDescriptorAtIndex(0);
	if (fd < 0) {
		sendVmFastReply(replyAddr, XSIM_DSERVER_CALLNUM_REGISTER_BACKING_FD, -EBADF);
		return;
	}
	auto found = DarlingServer::processRegistry().lookupEntryByID(requestMessage.pid());
	if (!found) {
		::close(fd);
		sendVmFastReply(replyAddr, XSIM_DSERVER_CALLNUM_REGISTER_BACKING_FD, -ESRCH);
		return;
	}
	int rc = (*found)->registerBackingFd(static_cast<uintptr_t>(req.address), req.size, fd);
	sendVmFastReply(replyAddr, XSIM_DSERVER_CALLNUM_REGISTER_BACKING_FD, rc);
}

void handleUntrackNamedCall(DarlingServer::Message&& requestMessage) {
	DarlingServer::Address replyAddr = requestMessage.address();
	if (requestMessage.data().size() != sizeof(xsim_untrack_named_req_t) ||
	    requestMessage.descriptorCount() != 0) {
		sendVmFastReply(replyAddr, XSIM_DSERVER_CALLNUM_UNTRACK_NAMED, -EINVAL);
		return;
	}
	xsim_untrack_named_req_t req{};
	std::memcpy(&req, requestMessage.data().data(), sizeof(req));
	auto found = DarlingServer::processRegistry().lookupEntryByID(requestMessage.pid());
	if (!found) {
		sendVmFastReply(replyAddr, XSIM_DSERVER_CALLNUM_UNTRACK_NAMED, -ESRCH);
		return;
	}
	int rc = (*found)->untrackNamedMappingVerified(req.address, req.size);
	sendVmFastReply(replyAddr, XSIM_DSERVER_CALLNUM_UNTRACK_NAMED, rc);
}

struct xsim_map_named_req_t {
	uint32_t number;
	int32_t pid;
	int32_t tid;
	uint32_t architecture;
	uint32_t port_name;
	uint32_t flags;
	uint64_t initial_size;
	uint64_t offset;
	uint64_t reserved_addr;
	uint64_t reserved_size;
	uint32_t copy;
	int32_t cur_protection;
	int32_t max_protection;
	int32_t inheritance;
	uint32_t mask;
	uint32_t pad0;
};

struct xsim_map_named_reply_t {
	uint32_t number;
	int32_t code;
	uint64_t file_offset;
	uint64_t map_size;
	uint64_t within_page;
	int32_t linux_prot;
	int32_t effective_max;
	int32_t fd_index;
	int32_t pad0;
};

struct xsim_copy_arena_slot_ref_t {
	uint64_t arena_id;
	uint32_t slot_idx;
	uint32_t reserved;
};

struct xsim_map_named_releases_hdr_t {
	uint32_t release_count;
	uint32_t reserved;
};

struct xsim_map_named_arena_reply_t {
	xsim_map_named_reply_t base;
	uint64_t arena_id;
	uint32_t slot_idx;
	uint32_t arena_flags;
};

static_assert(sizeof(xsim_copy_arena_slot_ref_t) == 16, "unexpected xsim_copy_arena_slot_ref_t size");
static_assert(sizeof(xsim_map_named_releases_hdr_t) == 8, "unexpected xsim_map_named_releases_hdr_t size");
static_assert(sizeof(xsim_map_named_req_t) == 80, "unexpected xsim_map_named_req_t size");
static_assert(sizeof(xsim_map_named_reply_t) == 48, "unexpected xsim_map_named_reply_t size");
static_assert(sizeof(xsim_map_named_arena_reply_t) == 64, "unexpected xsim_map_named_arena_reply_t size");

void sendMapNamedReply(
	const DarlingServer::Address& replyAddr,
	int32_t code,
	uint64_t fileOffset,
	uint64_t mapSize,
	uint64_t withinPage,
	int32_t linuxProt,
	int32_t effectiveMax,
	int sendFd
) {
	xsim_map_named_reply_t payload{
		XSIM_DSERVER_CALLNUM_MAP_NAMED,
		code,
		fileOffset,
		mapSize,
		withinPage,
		linuxProt,
		effectiveMax,
		(sendFd >= 0) ? 0 : -1,
		0,
	};
	DarlingServer::Server::sharedInstance().sendRawReplyWithFd(replyAddr, &payload, sizeof(payload), sendFd);
}

void sendMapNamedArenaReply(
	const DarlingServer::Address& replyAddr,
	int32_t code,
	uint64_t fileOffset,
	uint64_t mapSize,
	uint64_t withinPage,
	int32_t linuxProt,
	int32_t effectiveMax,
	int sendFd,
	uint64_t arenaId,
	uint32_t slotIdx
) {
	xsim_map_named_arena_reply_t payload{
		{
			XSIM_DSERVER_CALLNUM_MAP_NAMED,
			code,
			fileOffset,
			mapSize,
			withinPage,
			linuxProt,
			effectiveMax,
			(sendFd >= 0) ? 0 : -1,
			0,
		},
		arenaId,
		slotIdx,
		0,
	};
	DarlingServer::Server::sharedInstance().sendRawReplyWithFd(replyAddr, &payload, sizeof(payload), sendFd);
}

class XsimMapNamedCall final : public DarlingServer::Call {
public:
	XsimMapNamedCall(
		std::shared_ptr<DarlingServer::Thread> thread,
		DarlingServer::Address replyAddr,
		dserver_rpc_callhdr_t* callHeader,
		std::shared_ptr<DarlingServer::Process> process,
		xsim_map_named_req_t req,
		std::vector<std::pair<uint64_t, uint32_t>> releases
	)
		: Call(std::move(thread), replyAddr, callHeader)
		, _process(std::move(process))
		, _req(req)
		, _releases(std::move(releases)) {}

	Number number() const override {
		return static_cast<Number>(XSIM_DSERVER_CALLNUM_MAP_NAMED);
	}

	void processCall() override {
		if (!_releases.empty()) {
			_process->releaseCopyArenaHolds(_releases.data(), _releases.size());
		}
		int32_t code = 46; /* KERN_NOT_SUPPORTED */
		int sendFd = -1;
		int fdOwned = 0;
		void* deferredPort = nullptr;
		uint64_t fileOffset = 0;
		uint64_t mapSize = 0;
		uint64_t withinPage = 0;
		int linuxProt = 0;
		int effectiveMax = 0;
		uint64_t arenaId = 0;
		uint32_t arenaSlot = 0;
		const bool arenaOk = (_req.flags & XSIM_MAP_NAMED_FLAG_ARENA_OK) != 0;
		dtape_task_t* task = _process->lookupTask(/*retain=*/true, /*waitForExec=*/false);
		if (task) {
			code = dtape_task_map_named_fast(
				task,
				_req.port_name,
				_req.reserved_addr,
				_req.reserved_size,
				_req.initial_size,
				static_cast<uint64_t>(_req.mask),
				static_cast<int>(_req.flags),
				_req.offset,
				static_cast<int>(_req.copy),
				_req.cur_protection,
				_req.max_protection,
				_req.inheritance,
				&sendFd,
				&fileOffset,
				&mapSize,
				&withinPage,
				&linuxProt,
				&effectiveMax,
				&fdOwned,
				&deferredPort,
				&arenaId,
				&arenaSlot);
			dtape_task_release(task);
		}
		if (code == 0 && arenaId != 0) {
			if (!_process->recordCopyArenaHold(arenaId, arenaSlot)) {
				dtape_copy_arena_slot_release_by_id(arenaId, arenaSlot);
				arenaId = 0;
				arenaSlot = 0;
				code = 46;
			}
		}
		if (code != 0) {
			if (fdOwned && sendFd >= 0) {
				::close(sendFd);
			}
			dtape_finish_map_named_fast(deferredPort);
			sendFd = -1;
			fdOwned = 0;
			deferredPort = nullptr;
			arenaId = 0;
			arenaSlot = 0;
		}
		std::shared_ptr<DarlingServer::Call> selfKeepAlive;
		if (auto th = _thread.lock()) {
			selfKeepAlive = th->deactivateCallRaw(this);
		}
		if (arenaOk) {
			sendMapNamedArenaReply(
				_replyAddress, code, fileOffset, mapSize, withinPage, linuxProt, effectiveMax,
				sendFd, arenaId, arenaSlot);
		} else {
			sendMapNamedReply(_replyAddress, code, fileOffset, mapSize, withinPage, linuxProt, effectiveMax, sendFd);
		}
		if (fdOwned && sendFd >= 0) {
			::close(sendFd);
		}
		dtape_finish_map_named_fast(deferredPort);
	}

	std::vector<std::pair<uint64_t, uint32_t>> takeReleases() {
		return std::move(_releases);
	}

private:
	std::shared_ptr<DarlingServer::Process> _process;
	xsim_map_named_req_t _req;
	std::vector<std::pair<uint64_t, uint32_t>> _releases;
};

std::shared_ptr<DarlingServer::Call> handleMapNamedCall(DarlingServer::Message&& requestMessage) {
	DarlingServer::Address replyAddr = requestMessage.address();
	if (requestMessage.data().size() < sizeof(xsim_map_named_req_t) ||
	    requestMessage.descriptorCount() != 0) {
		sendMapNamedReply(replyAddr, 4 /* KERN_INVALID_ARGUMENT */, 0, 0, 0, 0, 0, -1);
		return nullptr;
	}
	xsim_map_named_req_t req{};
	std::memcpy(&req, requestMessage.data().data(), sizeof(req));
	const bool arenaOk = (req.flags & XSIM_MAP_NAMED_FLAG_ARENA_OK) != 0;
	std::vector<std::pair<uint64_t, uint32_t>> releases;
	if (requestMessage.data().size() != sizeof(xsim_map_named_req_t)) {
		if (requestMessage.data().size() < sizeof(xsim_map_named_req_t) + sizeof(xsim_map_named_releases_hdr_t)) {
			if (arenaOk) {
				sendMapNamedArenaReply(replyAddr, 4, 0, 0, 0, 0, 0, -1, 0, 0);
			} else {
				sendMapNamedReply(replyAddr, 4, 0, 0, 0, 0, 0, -1);
			}
			return nullptr;
		}
		xsim_map_named_releases_hdr_t relHdr{};
		std::memcpy(&relHdr, requestMessage.data().data() + sizeof(xsim_map_named_req_t), sizeof(relHdr));
		const size_t expectedSize = sizeof(xsim_map_named_req_t) + sizeof(xsim_map_named_releases_hdr_t) +
		                            static_cast<size_t>(relHdr.release_count) * sizeof(xsim_copy_arena_slot_ref_t);
		if (relHdr.release_count > XSIM_MAX_PIGGYBACK_RELEASES ||
		    requestMessage.data().size() != expectedSize) {
			if (arenaOk) {
				sendMapNamedArenaReply(replyAddr, 4, 0, 0, 0, 0, 0, -1, 0, 0);
			} else {
				sendMapNamedReply(replyAddr, 4, 0, 0, 0, 0, 0, -1);
			}
			return nullptr;
		}
		if (relHdr.release_count > 0) {
			releases.reserve(relHdr.release_count);
			const uint8_t* ptr = requestMessage.data().data() + sizeof(xsim_map_named_req_t) + sizeof(xsim_map_named_releases_hdr_t);
			for (uint32_t i = 0; i < relHdr.release_count; ++i) {
				xsim_copy_arena_slot_ref_t slotRef{};
				std::memcpy(&slotRef, ptr + i * sizeof(xsim_copy_arena_slot_ref_t), sizeof(slotRef));
				releases.emplace_back(slotRef.arena_id, slotRef.slot_idx);
			}
		}
	}
	auto found = DarlingServer::processRegistry().lookupEntryByID(requestMessage.pid());
	if (!found || !(*found) || (*found)->nsid() != req.pid || (*found)->isDead()) {
		if (arenaOk) {
			sendMapNamedArenaReply(replyAddr, 46 /* KERN_NOT_SUPPORTED */, 0, 0, 0, 0, 0, -1, 0, 0);
		} else {
			sendMapNamedReply(replyAddr, 46 /* KERN_NOT_SUPPORTED */, 0, 0, 0, 0, 0, -1);
		}
		return nullptr;
	}
	std::shared_ptr<DarlingServer::Process> process = *found;
	dserver_rpc_callhdr_t hdr{
		static_cast<dserver_callnum_t>(req.number),
		req.pid,
		req.tid,
		static_cast<dserver_rpc_architecture_t>(req.architecture),
	};
	auto tFound = DarlingServer::threadRegistry().lookupEntryByNSID(req.tid);
	if (tFound && *tFound && (*tFound)->process() == process) {
		auto call = std::make_shared<XsimMapNamedCall>(*tFound, replyAddr, &hdr, process, req, std::move(releases));
		if ((*tFound)->trySetInlineCall(call)) {
			return call;
		}
		releases.clear();
		auto fallback = std::make_shared<XsimMapNamedCall>(
			std::shared_ptr<DarlingServer::Thread>(), replyAddr, &hdr, process, req, std::move(call->takeReleases()));
		DarlingServer::Thread::kernelAsync([process, fallback]() {
			const bool statsOn = DarlingServer::Call::callStatsEnabled();
			const uint64_t t0 = statsOn ? xsimCallStatNowNs() : 0;
			fallback->processCall();
			if (statsOn) {
				DarlingServer::Call::recordCallExecStats(
					XSIM_DSERVER_CALLNUM_MAP_NAMED,
					xsimCallStatNowNs() - t0,
					/*isInline=*/false,
					/*isKernel=*/false,
					/*isResume=*/false,
					process->id(),
					process->nsid());
			}
		});
		return nullptr;
	}
	auto fallback = std::make_shared<XsimMapNamedCall>(std::shared_ptr<DarlingServer::Thread>(), replyAddr, &hdr, process, req, std::move(releases));
	DarlingServer::Thread::kernelAsync([process, fallback]() {
		const bool statsOn = DarlingServer::Call::callStatsEnabled();
		const uint64_t t0 = statsOn ? xsimCallStatNowNs() : 0;
		fallback->processCall();
		if (statsOn) {
			DarlingServer::Call::recordCallExecStats(
				XSIM_DSERVER_CALLNUM_MAP_NAMED,
				xsimCallStatNowNs() - t0,
				/*isInline=*/false,
				/*isKernel=*/false,
				/*isResume=*/false,
				process->id(),
				process->nsid());
		}
	});
	return nullptr;
}

struct xsim_make_named_copy_req_t {
	uint32_t number;
	int32_t pid;
	int32_t tid;
	uint32_t architecture;
	int32_t fd_index;
	uint32_t protections;
	uint64_t map_size;
	uint64_t data_offset;
};

struct xsim_make_named_copy_arena_req_t {
	xsim_make_named_copy_req_t base;
	uint64_t arena_id;
	uint32_t slot_idx;
	uint32_t reserved;
};

struct xsim_make_named_copy_reply_t {
	uint32_t number;
	int32_t code;
	uint32_t port_name;
	uint32_t reserved;
};

static_assert(sizeof(xsim_make_named_copy_req_t) == 40, "unexpected xsim_make_named_copy_req_t size");
static_assert(sizeof(xsim_make_named_copy_arena_req_t) == 56, "unexpected xsim_make_named_copy_arena_req_t size");
static_assert(sizeof(xsim_make_named_copy_reply_t) == 16, "unexpected xsim_make_named_copy_reply_t size");

void sendMakeNamedCopyReply(
	const DarlingServer::Address& replyAddr,
	int32_t code,
	uint32_t portName
) {
	xsim_make_named_copy_reply_t payload{
		XSIM_DSERVER_CALLNUM_MAKE_NAMED_COPY,
		code,
		portName,
		0,
	};
	DarlingServer::Server::sharedInstance().sendRawReply(replyAddr, &payload, sizeof(payload));
}

class XsimMakeNamedCopyCall final : public DarlingServer::Call {
public:
	XsimMakeNamedCopyCall(
		std::shared_ptr<DarlingServer::Thread> thread,
		DarlingServer::Address replyAddr,
		dserver_rpc_callhdr_t* callHeader,
		std::shared_ptr<DarlingServer::Process> process,
		xsim_make_named_copy_req_t req,
		int fd,
		bool isArena = false,
		uint64_t arenaId = 0,
		uint32_t slotIdx = 0
	)
		: Call(std::move(thread), replyAddr, callHeader)
		, _process(std::move(process))
		, _req(req)
		, _fd(fd)
		, _isArena(isArena)
		, _arenaId(arenaId)
		, _slotIdx(slotIdx) {}

	~XsimMakeNamedCopyCall() override {
		if (_fd >= 0) {
			::close(_fd);
			_fd = -1;
		}
	}

	Number number() const override {
		return static_cast<Number>(XSIM_DSERVER_CALLNUM_MAKE_NAMED_COPY);
	}

	void clearThread() {
		_thread.reset();
	}

	void processCall() override {
		int fd = _fd;
		_fd = -1;
		int32_t code = 46; /* KERN_NOT_SUPPORTED */
		uint32_t portName = 0;
		dtape_task_t* task = _process->lookupTask(/*retain=*/true, /*waitForExec=*/false);
		if (task) {
			if (_isArena) {
				code = dtape_task_make_named_copy_arena(
					task,
					_arenaId,
					_slotIdx,
					_req.map_size,
					_req.data_offset,
					_req.protections,
					&portName);
			} else {
				code = dtape_task_make_named_copy_fast(
					task,
					fd,
					_req.map_size,
					_req.data_offset,
					_req.protections,
					&portName);
			}
			dtape_task_release(task);
		} else if (fd >= 0) {
			::close(fd);
		}
		if (code != 0) {
			portName = 0;
		}
		std::shared_ptr<DarlingServer::Call> selfKeepAlive;
		if (auto th = _thread.lock()) {
			selfKeepAlive = th->deactivateCallRaw(this);
		}
		sendMakeNamedCopyReply(_replyAddress, code, portName);
	}

private:
	std::shared_ptr<DarlingServer::Process> _process;
	xsim_make_named_copy_req_t _req;
	int _fd = -1;
	bool _isArena = false;
	uint64_t _arenaId = 0;
	uint32_t _slotIdx = 0;
};

std::shared_ptr<DarlingServer::Call> handleMakeNamedCopyCall(DarlingServer::Message&& requestMessage) {
	DarlingServer::Address replyAddr = requestMessage.address();
	const size_t msgSize = requestMessage.data().size();
	const size_t descCount = requestMessage.descriptorCount();
	bool isArena = false;
	xsim_make_named_copy_req_t req{};
	uint64_t arenaId = 0;
	uint32_t slotIdx = 0;
	int fd = -1;

	if (msgSize == sizeof(xsim_make_named_copy_req_t) && descCount == 1) {
		std::memcpy(&req, requestMessage.data().data(), sizeof(req));
		if (req.fd_index != 0) {
			sendMakeNamedCopyReply(replyAddr, 4 /* KERN_INVALID_ARGUMENT */, 0);
			return nullptr;
		}
		fd = requestMessage.extractDescriptorAtIndex(0);
		if (fd < 0) {
			sendMakeNamedCopyReply(replyAddr, 4 /* KERN_INVALID_ARGUMENT */, 0);
			return nullptr;
		}
	} else if (msgSize == sizeof(xsim_make_named_copy_arena_req_t) && descCount == 0) {
		xsim_make_named_copy_arena_req_t areq{};
		std::memcpy(&areq, requestMessage.data().data(), sizeof(areq));
		if (areq.base.fd_index != -1 || areq.arena_id == 0) {
			sendMakeNamedCopyReply(replyAddr, 4 /* KERN_INVALID_ARGUMENT */, 0);
			return nullptr;
		}
		isArena = true;
		req = areq.base;
		arenaId = areq.arena_id;
		slotIdx = areq.slot_idx;
	} else {
		sendMakeNamedCopyReply(replyAddr, 4 /* KERN_INVALID_ARGUMENT */, 0);
		return nullptr;
	}

	auto found = DarlingServer::processRegistry().lookupEntryByID(requestMessage.pid());
	if (!found || !(*found) || (*found)->nsid() != req.pid || (*found)->isDead()) {
		if (fd >= 0) ::close(fd);
		sendMakeNamedCopyReply(replyAddr, 46 /* KERN_NOT_SUPPORTED */, 0);
		return nullptr;
	}
	std::shared_ptr<DarlingServer::Process> process = *found;
	dserver_rpc_callhdr_t hdr{
		static_cast<dserver_callnum_t>(req.number),
		req.pid,
		req.tid,
		static_cast<dserver_rpc_architecture_t>(req.architecture),
	};
	auto tFound = DarlingServer::threadRegistry().lookupEntryByNSID(req.tid);
	auto call = std::make_shared<XsimMakeNamedCopyCall>(
		(tFound && *tFound && (*tFound)->process() == process) ? *tFound : nullptr,
		replyAddr,
		&hdr,
		process,
		req,
		fd,
		isArena,
		arenaId,
		slotIdx);
	if (tFound && *tFound && (*tFound)->process() == process && (*tFound)->trySetInlineCall(call)) {
		return call;
	}
	call->clearThread();
	DarlingServer::Thread::kernelAsync([process, call]() {
		const bool statsOn = DarlingServer::Call::callStatsEnabled();
		const uint64_t t0 = statsOn ? xsimCallStatNowNs() : 0;
		call->processCall();
		if (statsOn) {
			DarlingServer::Call::recordCallExecStats(
				XSIM_DSERVER_CALLNUM_MAKE_NAMED_COPY,
				xsimCallStatNowNs() - t0,
				/*isInline=*/false,
				/*isKernel=*/false,
				/*isResume=*/false,
				process->id(),
				process->nsid());
		}
	});
	return nullptr;
}

struct xsim_register_copy_arena_req_t {
	uint32_t number;
	int32_t pid;
	int32_t tid;
	uint32_t architecture;
	int32_t fd_index;
	uint32_t reserved;
	uint64_t arena_bytes;
};

struct xsim_register_copy_arena_reply_t {
	uint32_t number;
	int32_t code;
	int32_t status_fd_index;
	uint32_t reserved;
	uint64_t arena_id;
};

static_assert(sizeof(xsim_register_copy_arena_req_t) == 32, "unexpected xsim_register_copy_arena_req_t size");
static_assert(sizeof(xsim_register_copy_arena_reply_t) == 24, "unexpected xsim_register_copy_arena_reply_t size");

void sendRegisterCopyArenaReply(const DarlingServer::Address& replyAddr, int32_t code, uint64_t arenaId, int statusFd) {
	xsim_register_copy_arena_reply_t payload{
		XSIM_DSERVER_CALLNUM_REGISTER_COPY_ARENA,
		code,
		(statusFd >= 0) ? 0 : -1,
		0,
		arenaId,
	};
	DarlingServer::Server::sharedInstance().sendRawReplyWithFd(replyAddr, &payload, sizeof(payload), statusFd);
}

class XsimRegisterCopyArenaCall final : public DarlingServer::Call {
public:
	XsimRegisterCopyArenaCall(
		std::shared_ptr<DarlingServer::Thread> thread,
		DarlingServer::Address replyAddr,
		dserver_rpc_callhdr_t* callHeader,
		std::shared_ptr<DarlingServer::Process> process,
		xsim_register_copy_arena_req_t req,
		int fd
	)
		: Call(std::move(thread), replyAddr, callHeader)
		, _process(std::move(process))
		, _req(req)
		, _fd(fd) {}

	~XsimRegisterCopyArenaCall() override {
		if (_fd >= 0) {
			::close(_fd);
			_fd = -1;
		}
	}

	Number number() const override {
		return static_cast<Number>(XSIM_DSERVER_CALLNUM_REGISTER_COPY_ARENA);
	}

	void clearThread() {
		_thread.reset();
	}

	void processCall() override {
		int fd = _fd;
		_fd = -1;
		int32_t code = -ESRCH;
		uint64_t arenaId = 0;
		int statusFd = -1;
		dtape_task_t* task = _process->lookupTask(/*retain=*/true, /*waitForExec=*/false);
		if (task) {
			code = dtape_copy_arena_register(task, fd, _req.arena_bytes, &arenaId, &statusFd);
			dtape_task_release(task);
		} else if (fd >= 0) {
			::close(fd);
		}
		if (code != 0) {
			if (statusFd >= 0) {
				::close(statusFd);
				statusFd = -1;
			}
			arenaId = 0;
		}
		std::shared_ptr<DarlingServer::Call> selfKeepAlive;
		if (auto th = _thread.lock()) {
			selfKeepAlive = th->deactivateCallRaw(this);
		}
		sendRegisterCopyArenaReply(_replyAddress, code, arenaId, statusFd);
		if (statusFd >= 0) {
			::close(statusFd);
		}
	}

private:
	std::shared_ptr<DarlingServer::Process> _process;
	xsim_register_copy_arena_req_t _req;
	int _fd = -1;
};

std::shared_ptr<DarlingServer::Call> handleRegisterCopyArenaCall(DarlingServer::Message&& requestMessage) {
	DarlingServer::Address replyAddr = requestMessage.address();
	if (requestMessage.data().size() != sizeof(xsim_register_copy_arena_req_t) ||
	    requestMessage.descriptorCount() != 1) {
		sendRegisterCopyArenaReply(replyAddr, -EINVAL, 0, -1);
		return nullptr;
	}
	xsim_register_copy_arena_req_t req{};
	std::memcpy(&req, requestMessage.data().data(), sizeof(req));
	if (req.fd_index != 0) {
		sendRegisterCopyArenaReply(replyAddr, -EINVAL, 0, -1);
		return nullptr;
	}
	int fd = requestMessage.extractDescriptorAtIndex(0);
	if (fd < 0) {
		sendRegisterCopyArenaReply(replyAddr, -EBADF, 0, -1);
		return nullptr;
	}
	auto found = DarlingServer::processRegistry().lookupEntryByID(requestMessage.pid());
	if (!found || !(*found) || (*found)->nsid() != req.pid || (*found)->isDead()) {
		::close(fd);
		sendRegisterCopyArenaReply(replyAddr, -ESRCH, 0, -1);
		return nullptr;
	}
	std::shared_ptr<DarlingServer::Process> process = *found;
	dserver_rpc_callhdr_t hdr{
		static_cast<dserver_callnum_t>(req.number),
		req.pid,
		req.tid,
		static_cast<dserver_rpc_architecture_t>(req.architecture),
	};
	auto tFound = DarlingServer::threadRegistry().lookupEntryByNSID(req.tid);
	auto call = std::make_shared<XsimRegisterCopyArenaCall>(
		(tFound && *tFound && (*tFound)->process() == process) ? *tFound : nullptr,
		replyAddr, &hdr, process, req, fd);
	if (tFound && *tFound && (*tFound)->process() == process && (*tFound)->trySetInlineCall(call)) {
		return call;
	}
	call->clearThread();
	DarlingServer::Thread::kernelAsync([call]() {
		call->processCall();
	});
	return nullptr;
}

struct xsim_open_copy_arena_req_t {
	uint32_t number;
	int32_t pid;
	int32_t tid;
	uint32_t architecture;
	uint64_t arena_id;
};

struct xsim_open_copy_arena_reply_t {
	uint32_t number;
	int32_t code;
	int32_t fd_index;
	uint32_t reserved;
	uint64_t arena_bytes;
};

static_assert(sizeof(xsim_open_copy_arena_req_t) == 24, "unexpected xsim_open_copy_arena_req_t size");
static_assert(sizeof(xsim_open_copy_arena_reply_t) == 24, "unexpected xsim_open_copy_arena_reply_t size");

void sendOpenCopyArenaReply(const DarlingServer::Address& replyAddr, int32_t code, int fd, uint64_t arenaBytes) {
	xsim_open_copy_arena_reply_t payload{
		XSIM_DSERVER_CALLNUM_OPEN_COPY_ARENA,
		code,
		(fd >= 0) ? 0 : -1,
		0,
		arenaBytes,
	};
	DarlingServer::Server::sharedInstance().sendRawReplyWithFd(replyAddr, &payload, sizeof(payload), fd);
}

class XsimOpenCopyArenaCall final : public DarlingServer::Call {
public:
	XsimOpenCopyArenaCall(
		std::shared_ptr<DarlingServer::Thread> thread,
		DarlingServer::Address replyAddr,
		dserver_rpc_callhdr_t* callHeader,
		xsim_open_copy_arena_req_t req
	)
		: Call(std::move(thread), replyAddr, callHeader)
		, _req(req) {}

	Number number() const override {
		return static_cast<Number>(XSIM_DSERVER_CALLNUM_OPEN_COPY_ARENA);
	}

	void processCall() override {
		int roFd = -1;
		uint64_t arenaBytes = 0;
		int32_t code = dtape_copy_arena_open_ro(_req.arena_id, &roFd, &arenaBytes);
		if (code != 0) {
			if (roFd >= 0) {
				::close(roFd);
				roFd = -1;
			}
			arenaBytes = 0;
		}
		std::shared_ptr<DarlingServer::Call> selfKeepAlive;
		if (auto th = _thread.lock()) {
			selfKeepAlive = th->deactivateCallRaw(this);
		}
		sendOpenCopyArenaReply(_replyAddress, code, roFd, arenaBytes);
		if (roFd >= 0) {
			::close(roFd);
		}
	}

private:
	xsim_open_copy_arena_req_t _req;
};

std::shared_ptr<DarlingServer::Call> handleOpenCopyArenaCall(DarlingServer::Message&& requestMessage) {
	DarlingServer::Address replyAddr = requestMessage.address();
	if (requestMessage.data().size() != sizeof(xsim_open_copy_arena_req_t) ||
	    requestMessage.descriptorCount() != 0) {
		sendOpenCopyArenaReply(replyAddr, -EINVAL, -1, 0);
		return nullptr;
	}
	xsim_open_copy_arena_req_t req{};
	std::memcpy(&req, requestMessage.data().data(), sizeof(req));
	auto found = DarlingServer::processRegistry().lookupEntryByID(requestMessage.pid());
	if (!found || !(*found) || (*found)->nsid() != req.pid || (*found)->isDead()) {
		sendOpenCopyArenaReply(replyAddr, -ESRCH, -1, 0);
		return nullptr;
	}
	std::shared_ptr<DarlingServer::Process> process = *found;
	dserver_rpc_callhdr_t hdr{
		static_cast<dserver_callnum_t>(req.number),
		req.pid,
		req.tid,
		static_cast<dserver_rpc_architecture_t>(req.architecture),
	};
	auto tFound = DarlingServer::threadRegistry().lookupEntryByNSID(req.tid);
	if (tFound && *tFound && (*tFound)->process() == process) {
		auto call = std::make_shared<XsimOpenCopyArenaCall>(*tFound, replyAddr, &hdr, req);
		if ((*tFound)->trySetInlineCall(call)) {
			return call;
		}
	}
	auto fallback = std::make_shared<XsimOpenCopyArenaCall>(std::shared_ptr<DarlingServer::Thread>(), replyAddr, &hdr, req);
	DarlingServer::Thread::kernelAsync([fallback]() {
		fallback->processCall();
	});
	return nullptr;
}

struct xsim_release_copy_slots_req_t {
	uint32_t number;
	int32_t pid;
	int32_t tid;
	uint32_t architecture;
	uint32_t count;
	uint32_t reserved;
};

struct xsim_release_copy_slots_reply_t {
	uint32_t number;
	int32_t code;
};

static_assert(sizeof(xsim_release_copy_slots_req_t) == 24, "unexpected xsim_release_copy_slots_req_t size");
static_assert(sizeof(xsim_release_copy_slots_reply_t) == 8, "unexpected xsim_release_copy_slots_reply_t size");

void sendReleaseCopySlotsReply(const DarlingServer::Address& replyAddr, int32_t code) {
	xsim_release_copy_slots_reply_t payload{
		XSIM_DSERVER_CALLNUM_RELEASE_COPY_SLOTS,
		code,
	};
	DarlingServer::Server::sharedInstance().sendRawReply(replyAddr, &payload, sizeof(payload));
}

class XsimReleaseCopySlotsCall final : public DarlingServer::Call {
public:
	XsimReleaseCopySlotsCall(
		std::shared_ptr<DarlingServer::Thread> thread,
		DarlingServer::Address replyAddr,
		dserver_rpc_callhdr_t* callHeader,
		std::shared_ptr<DarlingServer::Process> process,
		std::vector<std::pair<uint64_t, uint32_t>> slots
	)
		: Call(std::move(thread), replyAddr, callHeader)
		, _process(std::move(process))
		, _slots(std::move(slots)) {}

	Number number() const override {
		return static_cast<Number>(XSIM_DSERVER_CALLNUM_RELEASE_COPY_SLOTS);
	}

	void processCall() override {
		if (!_slots.empty()) {
			_process->releaseCopyArenaHolds(_slots.data(), _slots.size());
		}
		std::shared_ptr<DarlingServer::Call> selfKeepAlive;
		if (auto th = _thread.lock()) {
			selfKeepAlive = th->deactivateCallRaw(this);
		}
		sendReleaseCopySlotsReply(_replyAddress, 0);
	}

	std::vector<std::pair<uint64_t, uint32_t>> takeSlots() {
		return std::move(_slots);
	}

private:
	std::shared_ptr<DarlingServer::Process> _process;
	std::vector<std::pair<uint64_t, uint32_t>> _slots;
};

std::shared_ptr<DarlingServer::Call> handleReleaseCopySlotsCall(DarlingServer::Message&& requestMessage) {
	DarlingServer::Address replyAddr = requestMessage.address();
	if (requestMessage.data().size() < sizeof(xsim_release_copy_slots_req_t) ||
	    requestMessage.descriptorCount() != 0) {
		sendReleaseCopySlotsReply(replyAddr, -EINVAL);
		return nullptr;
	}
	xsim_release_copy_slots_req_t req{};
	std::memcpy(&req, requestMessage.data().data(), sizeof(req));
	const size_t expectedSize = sizeof(xsim_release_copy_slots_req_t) +
	                            static_cast<size_t>(req.count) * sizeof(xsim_copy_arena_slot_ref_t);
	if (req.count > XSIM_MAX_PIGGYBACK_RELEASES || requestMessage.data().size() != expectedSize) {
		sendReleaseCopySlotsReply(replyAddr, -EINVAL);
		return nullptr;
	}
	auto found = DarlingServer::processRegistry().lookupEntryByID(requestMessage.pid());
	if (!found || !(*found) || (*found)->nsid() != req.pid || (*found)->isDead()) {
		sendReleaseCopySlotsReply(replyAddr, -ESRCH);
		return nullptr;
	}
	std::shared_ptr<DarlingServer::Process> process = *found;
	std::vector<std::pair<uint64_t, uint32_t>> slots;
	slots.reserve(req.count);
	const uint8_t* ptr = requestMessage.data().data() + sizeof(xsim_release_copy_slots_req_t);
	for (uint32_t i = 0; i < req.count; ++i) {
		xsim_copy_arena_slot_ref_t slotRef{};
		std::memcpy(&slotRef, ptr + i * sizeof(xsim_copy_arena_slot_ref_t), sizeof(slotRef));
		slots.emplace_back(slotRef.arena_id, slotRef.slot_idx);
	}
	dserver_rpc_callhdr_t hdr{
		static_cast<dserver_callnum_t>(req.number),
		req.pid,
		req.tid,
		static_cast<dserver_rpc_architecture_t>(req.architecture),
	};
	auto tFound = DarlingServer::threadRegistry().lookupEntryByNSID(req.tid);
	if (tFound && *tFound && (*tFound)->process() == process) {
		auto call = std::make_shared<XsimReleaseCopySlotsCall>(*tFound, replyAddr, &hdr, process, std::move(slots));
		if ((*tFound)->trySetInlineCall(call)) {
			return call;
		}
		auto fallback = std::make_shared<XsimReleaseCopySlotsCall>(
			std::shared_ptr<DarlingServer::Thread>(), replyAddr, &hdr, process, std::move(call->takeSlots()));
		DarlingServer::Thread::kernelAsync([fallback]() {
			fallback->processCall();
		});
		return nullptr;
	}
	auto fallback = std::make_shared<XsimReleaseCopySlotsCall>(
		std::shared_ptr<DarlingServer::Thread>(), replyAddr, &hdr, process, std::move(slots));
	DarlingServer::Thread::kernelAsync([fallback]() {
		fallback->processCall();
	});
	return nullptr;
}

struct MainImageCommitJob {
	std::shared_ptr<DarlingServer::Process> process;
	DarlingServer::Address replyAddr;
	int imageFd = -1;
	bool callerMain = false;
	uint64_t offset = 0;
	uint64_t size = 0;
	uintptr_t header = 0;
	int32_t linuxPid = 0;
	int32_t darwinPid = 0;
};

void sendMainImageCommitReply(
	const DarlingServer::Address& replyAddr,
	int code,
	uint64_t epoch,
	uint32_t auditPid,
	uint32_t auditVersion,
	uint32_t closed
) {
	dserver_rpc_reply_main_image_commit_t replyStruct{};
	replyStruct.header.number = dserver_callnum_main_image_commit;
	replyStruct.header.code = code;
	replyStruct.body.epoch = epoch;
	replyStruct.body.audit_pid = auditPid;
	replyStruct.body.audit_version = auditVersion;
	replyStruct.body.closed = closed;
	SavedReplyCapture::recordUnownedRaw(replyAddr, &replyStruct, sizeof(replyStruct));
	DarlingServer::Server::sharedInstance().sendRawReply(replyAddr, &replyStruct, sizeof(replyStruct));
}

struct CsopsStatusJob {
	std::shared_ptr<DarlingServer::Process> caller;
	std::shared_ptr<DarlingServer::Thread> thread;
	DarlingServer::Address replyAddr;
	bool requestShapeValid = false;
	int32_t headerPid = 0;
	int32_t pid = 0;
	uint32_t operation = 0;
	uint64_t output = 0;
	uint64_t usersize = 0;
	uint64_t audit = 0;
	bool withAudit = false;
	int32_t linuxPid = 0;
	int32_t darwinPid = 0;
};

void sendCsopsStatusReply(const DarlingServer::Address& replyAddr, int32_t code) {
	dserver_rpc_reply_csops_status_t replyStruct{};
	replyStruct.header.number = dserver_callnum_csops_status;
	replyStruct.header.code = code;
	SavedReplyCapture::recordUnownedRaw(replyAddr, &replyStruct, sizeof(replyStruct));
	DarlingServer::Server::sharedInstance().sendRawReply(replyAddr, &replyStruct, sizeof(replyStruct));
}

struct XsimMachInlineReqMeta {
	uint32_t magic;
	uint16_t send_inline_len;
	uint16_t recv_inline_cap;
};

struct XsimMachInlineReplyHdr {
	dserver_rpc_reply_mach_msg_overwrite_t base;
	uint32_t magic;
	uint16_t recv_inline_len;
	uint16_t reserved;
};

static_assert(sizeof(dserver_rpc_call_mach_msg_overwrite_t) == 56, "unexpected call_mach_msg_overwrite size");
static_assert(sizeof(XsimMachInlineReqMeta) == 8, "unexpected XsimMachInlineReqMeta size");
static_assert(sizeof(XsimMachInlineReplyHdr) == 16, "unexpected XsimMachInlineReplyHdr size");

auto& getCsopsStatusPool() {
	static BoundedWorkerPool<CsopsStatusJob, void(*)(CsopsStatusJob&&), void(*)(CsopsStatusJob&)> pool(
		4,
		"xsim-csops",
		[](CsopsStatusJob&& job) {
			const bool statsOn = DarlingServer::Call::callStatsEnabled();
			const uint64_t t0 = statsOn ? xsimCallStatNowNs() : 0;
			int code = -3;
			if (!job.requestShapeValid) {
				code = -22;
			} else if (job.caller && job.thread && job.thread->process() == job.caller &&
					job.headerPid == job.caller->nsid()) {
				code = DarlingServer::Process::codeSigningStatus(
					job.caller, job.pid, job.operation, job.output, job.usersize, job.audit, job.withAudit);
			}
			sendCsopsStatusReply(job.replyAddr, code);
			if (statsOn) {
				DarlingServer::Call::recordCallExecStats(
					dserver_callnum_csops_status,
					xsimCallStatNowNs() - t0,
					/*isInline=*/false,
					/*isKernel=*/false,
					/*isResume=*/false,
					job.linuxPid,
					job.darwinPid);
			}
		},
		[](CsopsStatusJob&) {});
	return pool;
}

auto& getMainImageCommitPool() {
	static const size_t workers = std::min<size_t>(
		std::max<size_t>(4, static_cast<size_t>(std::thread::hardware_concurrency())), 8);
	static BoundedWorkerPool<MainImageCommitJob, void(*)(MainImageCommitJob&&), void(*)(MainImageCommitJob&)> pool(
		workers,
		"xsim-main-img",
		[](MainImageCommitJob&& job) {
			const bool statsOn = DarlingServer::Call::callStatsEnabled();
			const uint64_t t0 = statsOn ? xsimCallStatNowNs() : 0;
			uint64_t epoch = 0;
			uint32_t auditPid = 0;
			uint32_t auditVersion = 0;
			int code = -ESRCH;
			uint32_t closed = 0;
			if (job.process) {
				code = job.process->commitMainImage(
					job.imageFd,
					job.callerMain,
					job.offset,
					job.size,
					job.header,
					epoch,
					auditPid,
					auditVersion);
				closed = 1;
			} else if (job.imageFd >= 0) {
				::close(job.imageFd);
			}
			sendMainImageCommitReply(job.replyAddr, code, epoch, auditPid, auditVersion, closed);
			if (statsOn) {
				DarlingServer::Call::recordCallExecStats(
					dserver_callnum_main_image_commit,
					xsimCallStatNowNs() - t0,
					/*isInline=*/false,
					/*isKernel=*/false,
					/*isResume=*/false,
					job.linuxPid,
					job.darwinPid);
			}
		},
		[](MainImageCommitJob& job) {
			if (job.imageFd >= 0) {
				::close(job.imageFd);
				job.imageFd = -1;
			}
		});
	return pool;
}

} // namespace

extern "C" bool dserver_profile_mach_msg(void) {
	if (!DarlingServer::Call::callStatsEnabled()) return false;
	auto thread = DarlingServer::Thread::currentThread();
	auto call = thread ? thread->activeCall() : nullptr;
	return call && call->number() == DarlingServer::Call::Number::MachMsgOverwrite;
}

extern "C" void dserver_count_mach_msg(dtape_mach_bucket bucket) {
	getCallStats().mach[bucket].fetch_add(1, std::memory_order_relaxed);
}

extern "C" int xsim_dserver_mig_stats_enabled(void) {
	return getCallStats().enabled ? 1 : 0;
}

extern "C" uint64_t xsim_dserver_mono_ns(void) {
	return xsimCallStatNowNs();
}

extern "C" void xsim_dserver_record_phase_stat(int32_t kind, uint64_t ns) {
	auto& stats = getCallStats();
	if (__builtin_expect(!stats.enabled, 1) || kind < 0 || kind >= 6) {
		return;
	}
	stats.phase_counts[kind].fetch_add(1, std::memory_order_relaxed);
	stats.phase_ns[kind].fetch_add(ns, std::memory_order_relaxed);
}

extern "C" void xsim_dserver_record_mig_stat(int32_t msgh_id, uint64_t ns) {
	auto& stats = getCallStats();
	if (__builtin_expect(!stats.enabled, 1) || msgh_id == 0) {
		return;
	}
	const uint32_t mask = static_cast<uint32_t>(XSIM_CALL_STAT_MIG_SLOTS - 1U);
	uint32_t idx = (static_cast<uint32_t>(msgh_id) * 2654435761U) & mask;
	for (size_t probe = 0; probe < XSIM_CALL_STAT_MIG_SLOTS; ++probe) {
		auto& slot = stats.mig_slots[idx];
		int32_t cur = slot.msgh_id.load(std::memory_order_acquire);
		if (cur == msgh_id) {
			slot.count.fetch_add(1, std::memory_order_relaxed);
			slot.total_ns.fetch_add(ns, std::memory_order_relaxed);
			return;
		}
		if (cur == 0) {
			int32_t expected = 0;
			if (slot.msgh_id.compare_exchange_strong(expected, msgh_id, std::memory_order_acq_rel)) {
				slot.count.fetch_add(1, std::memory_order_relaxed);
				slot.total_ns.fetch_add(ns, std::memory_order_relaxed);
				return;
			}
			if (expected == msgh_id) {
				slot.count.fetch_add(1, std::memory_order_relaxed);
				slot.total_ns.fetch_add(ns, std::memory_order_relaxed);
				return;
			}
		}
		idx = (idx + 1U) & mask;
	}
}

void DarlingServer::Call::dumpStats() {
	dumpCallStats();
}

bool DarlingServer::Call::callStatsEnabled() {
	return getCallStats().enabled;
}

void DarlingServer::Call::recordCallExecStats(
	uint32_t callnum,
	uint64_t execNs,
	bool isInline,
	bool isKernel,
	bool isResume,
	int32_t linuxPid,
	int32_t darwinPid
) {
	auto& stats = getCallStats();
	if (__builtin_expect(!stats.enabled, 1)) {
		return;
	}
	if (isKernel) {
		stats.kernel_async_count.fetch_add(1, std::memory_order_relaxed);
		stats.kernel_async_ns.fetch_add(execNs, std::memory_order_relaxed);
	}
	if (isResume) {
		stats.fiber_resume_count.fetch_add(1, std::memory_order_relaxed);
		stats.fiber_resume_ns.fetch_add(execNs, std::memory_order_relaxed);
	}
	if (callnum != dserver_callnum_invalid) {
		const size_t slot = callStatSlot(callnum);
		if (slot != XSIM_CALL_STAT_OTHER_SLOT &&
		    stats.raw_callnums[slot].load(std::memory_order_relaxed) == 0) {
			stats.raw_callnums[slot].store(callnum, std::memory_order_relaxed);
		}
		stats.total_ns[slot].fetch_add(execNs, std::memory_order_relaxed);
		if (!isResume) {
			stats.exec_counts[slot].fetch_add(1, std::memory_order_relaxed);
			if (isInline) {
				stats.inline_counts[slot].fetch_add(1, std::memory_order_relaxed);
			} else {
				stats.fiber_counts[slot].fetch_add(1, std::memory_order_relaxed);
			}
		}
	}
	const int32_t pidKey = isKernel ? -1 : linuxPid;
	if (pidKey != 0) {
		const uint32_t mask = static_cast<uint32_t>(XSIM_CALL_STAT_PID_SLOTS - 1U);
		uint32_t idx = (static_cast<uint32_t>(pidKey) * 2654435761U) & mask;
		for (size_t probe = 0; probe < XSIM_CALL_STAT_PID_SLOTS; ++probe) {
			auto& slot = stats.pid_slots[idx];
			int32_t cur = slot.linux_pid.load(std::memory_order_acquire);
			if (cur == pidKey) {
				slot.count.fetch_add(1, std::memory_order_relaxed);
				slot.total_ns.fetch_add(execNs, std::memory_order_relaxed);
				break;
			}
			if (cur == 0) {
				int32_t expected = 0;
				if (slot.linux_pid.compare_exchange_strong(expected, pidKey, std::memory_order_acq_rel)) {
					slot.darwin_pid.store(isKernel ? 0 : darwinPid, std::memory_order_relaxed);
					slot.count.fetch_add(1, std::memory_order_relaxed);
					slot.total_ns.fetch_add(execNs, std::memory_order_relaxed);
					break;
				}
				if (expected == pidKey) {
					slot.count.fetch_add(1, std::memory_order_relaxed);
					slot.total_ns.fetch_add(execNs, std::memory_order_relaxed);
					break;
				}
			}
			idx = (idx + 1U) & mask;
		}
	}
}

// Some check-in headers carry the forker's namespace PID. Never read
// padding as a PID when building against the compact client ABI.
template<class Body>
static auto checkinParent(const Body& body, int) -> decltype(body.parent_pid) {
	return body.parent_pid;
}
template<class Body>
static pid_t checkinParent(const Body&, long) {
	return 0;
}

static std::shared_ptr<DarlingServer::Process> createProcess(DarlingServer::Message& requestMessage) {
	using namespace DarlingServer;
	auto header = reinterpret_cast<dserver_rpc_callhdr_t*>(requestMessage.data().data());
	// An earlier queued sender may have claimed the namespace ID.
	if (processRegistry().lookupEntryByNSID(header->pid)) {
		throw std::runtime_error("Process ID already registered");
	}
	FD lifetimePipe;
	bool forkChild = false;
	pid_t parent = 0;

	if (header->number == dserver_callnum_checkin) {
		auto checkinCall = reinterpret_cast<dserver_rpc_call_checkin_t*>(header);
		if (checkinCall->body.lifetime_listener_pipe != -1) {
			lifetimePipe = FD(requestMessage.extractDescriptorAtIndex(checkinCall->body.lifetime_listener_pipe));
			checkinCall->body.lifetime_listener_pipe = -1;
		}
		forkChild = checkinCall->body.is_fork;
		if (forkChild) parent = checkinParent(checkinCall->body, 0);
	}

	return std::make_shared<Process>(requestMessage.pid(), header->pid, static_cast<Process::Architecture>(header->architecture), std::move(lifetimePipe), forkChild, parent);
}

std::shared_ptr<DarlingServer::Call> DarlingServer::Call::callFromMessage(Message&& requestMessage, ProcessRegistrations& registrations, bool replay) {
	if (requestMessage.data().size() < sizeof(dserver_rpc_callhdr_t)) {
		throw std::invalid_argument("Message buffer was too small for call header");
	}

	static const uid_t serverUid = getuid();
	if (requestMessage.uid() != serverUid) {
		throw std::runtime_error("System-reported message UID != darlingserver UID");
	}

	dserver_rpc_callhdr_t* header = reinterpret_cast<dserver_rpc_callhdr_t*>(requestMessage.data().data());
	if (header->number == dserver_callnum_checkin && requestMessage.data().size() < sizeof(dserver_rpc_call_checkin_t)) {
		throw std::invalid_argument("Truncated check-in");
	}
	if (!replay) recordCallStat(header->number);
	if (header->number == XSIM_DSERVER_CALLNUM_MACH_PORT_DEALLOCATE_BATCH)
		return handleMachPortDeallocateBatch(std::move(requestMessage));
	if (header->number == XSIM_DSERVER_CALLNUM_ADDFILESIGS) {
		handleAddFileSigsCall(std::move(requestMessage));
		return nullptr;
	}
	if (header->number == XSIM_DSERVER_CALLNUM_PROC_VERIFY_ID) {
		handleProcVerifyIdCall(std::move(requestMessage));
		return nullptr;
	}
	if (header->number == XSIM_DSERVER_CALLNUM_REGISTER_BACKING_FD) {
		handleRegisterBackingFdCall(std::move(requestMessage));
		return nullptr;
	}
	if (header->number == XSIM_DSERVER_CALLNUM_UNTRACK_NAMED) {
		handleUntrackNamedCall(std::move(requestMessage));
		return nullptr;
	}
	if (header->number == XSIM_DSERVER_CALLNUM_MAP_NAMED) {
		return handleMapNamedCall(std::move(requestMessage));
	}
	if (header->number == XSIM_DSERVER_CALLNUM_MAKE_NAMED_COPY) {
		return handleMakeNamedCopyCall(std::move(requestMessage));
	}
	if (header->number == XSIM_DSERVER_CALLNUM_REGISTER_COPY_ARENA) {
		return handleRegisterCopyArenaCall(std::move(requestMessage));
	}
	if (header->number == XSIM_DSERVER_CALLNUM_OPEN_COPY_ARENA) {
		return handleOpenCopyArenaCall(std::move(requestMessage));
	}
	if (header->number == XSIM_DSERVER_CALLNUM_RELEASE_COPY_SLOTS) {
		return handleReleaseCopySlotsCall(std::move(requestMessage));
	}
	std::shared_ptr<Call> result = nullptr;
	std::shared_ptr<Process> process = nullptr;
	std::shared_ptr<Thread> thread = nullptr;

	// first, make sure we know this call number
	switch (header->number) {
		case dserver_callnum_s2c:
		case dserver_callnum_push_reply:
		DSERVER_VALID_CALLNUM_CASES
			break;

		default:
			throw std::invalid_argument("Invalid call number");
	}

	if ((header->number & DSERVER_CALL_UNMANAGED_FLAG) == 0 && header->number != dserver_callnum_main_image_commit && header->number != dserver_callnum_csops_status && header->number != dserver_callnum_filesystem_identity) {
		// now let's lookup (and possibly create) the process and thread making this call
		process = processRegistry().lookupEntryByNSID(header->pid).value_or(nullptr);
		if (!process) {
			if (replay || processRegistry().lookupEntryByID(requestMessage.pid())) {
				throw std::runtime_error("Mismatched process registration");
			}
			registrations.begin(std::move(requestMessage), createProcess);
			return nullptr;
		}

		if (process->id() != requestMessage.pid()) {
			throw std::runtime_error("System-reported message PID != darlingserver-recorded PID");
		}

		thread = threadRegistry().registerIfAbsent(header->tid, [&]() {
			std::shared_ptr<Thread> tmp = nullptr;

			void* stackHint = nullptr;

			if (header->number == dserver_callnum_checkin) {
				auto checkinCall = reinterpret_cast<dserver_rpc_call_checkin_t*>(header);
				stackHint = reinterpret_cast<void*>(checkinCall->body.stack_hint);
			}

			try {
				tmp = std::make_shared<Thread>(process, header->tid, stackHint);
			} catch (std::system_error e) {
				return tmp;
			}

			tmp->setAddress(requestMessage.address());
			tmp->registerWithProcess();
			return tmp;
		});

		if (!thread) {
			callLog.error() << "Received call from non-existent thread?" << callLog.endLog;

			// ignore this call
			// TODO: instead of ignoring it, we should return a generic reply indicating `-ESRCH` or something like that.
			return nullptr;
		}

		if (thread->process() != process) {
			throw std::runtime_error("Message thread belongs to a different process");
		}
		thread->setAddress(requestMessage.address());
	}

    // Startup commit never creates a Process/Thread from caller-controlled IDs.
    // SCM_CREDENTIALS selects the actual existing process. Header TID remains
    // only a hint; the exact pinned preguest loader has one authorized main.
    if (header->number == dserver_callnum_main_image_commit || header->number == dserver_callnum_csops_status) {
        auto actual = processRegistry().lookupEntryByID(requestMessage.pid());
        if (actual) process = *actual;
        if (process) {
            if (header->number == dserver_callnum_main_image_commit) {
                auto main = threadRegistry().lookupEntryByID(process->id());
                if (main) thread = *main;
            } else {
                auto member = threadRegistry().lookupEntryByNSID(header->tid);
                if (member && (*member)->process() == process && header->pid == process->nsid()) thread = *member;
            }
        }
    }


    if (header->number == dserver_callnum_filesystem_identity) {
        auto actual = processRegistry().lookupEntryByID(requestMessage.pid());
        if (actual) process = *actual;
        if (process && header->pid == process->nsid()) {
            auto member = threadRegistry().lookupEntryByNSID(header->tid);
            if (member && (*member)->process() == process) thread = *member;
        }
        const bool filesystemShape = requestMessage.data().size() == sizeof(dserver_rpc_call_filesystem_identity_t) &&
            requestMessage.descriptorCount() == 1 &&
            reinterpret_cast<dserver_rpc_call_filesystem_identity_t*>(header)->body.fd == 0;
        const bool admitted = filesystemShape && process && thread && thread->process() == process &&
            process->id() > 0 && process->nsid() == header->pid && !process->isDead();
        int fd = filesystemShape ? requestMessage.extractDescriptorAtIndex(0) : -1;
        uint64_t expectedEpoch = filesystemShape
            ? reinterpret_cast<const dserver_rpc_call_filesystem_identity_t*>(header)->body.expected_epoch
            : 0;
        uint64_t epoch = 0;
        uint32_t low = 0, high = 0;
        int error = xsimTranslateFilesystemErrno(
            filesystemRegistry.lookup(fd, admitted, expectedEpoch, epoch, low, high));
        dserver_rpc_reply_filesystem_identity_t replyStruct{};
        replyStruct.header.number = dserver_callnum_filesystem_identity;
        replyStruct.header.code = -error;
        replyStruct.body.epoch = epoch;
        replyStruct.body.low = low;
        replyStruct.body.high = high;
        Server::sharedInstance().sendRawReply(requestMessage.address(), &replyStruct, sizeof(replyStruct));
        return nullptr;
    }

	if (header->number == dserver_callnum_main_image_commit) {
		const size_t msgSize = requestMessage.data().size();
		bool descriptorShapeValid = false;
		int imageFd = -1;
		uint64_t offset = 0;
		uint64_t size = 0;
		uintptr_t imgHeader = 0;
		if (msgSize >= sizeof(dserver_rpc_call_main_image_commit_t)) {
			const auto* callStruct = reinterpret_cast<const dserver_rpc_call_main_image_commit_t*>(header);
			descriptorShapeValid = (msgSize == sizeof(dserver_rpc_call_main_image_commit_t)) &&
				requestMessage.descriptorCount() == 1 &&
				callStruct->body.image == 0;
			if (callStruct->body.image >= 0 &&
				static_cast<size_t>(callStruct->body.image) < requestMessage.descriptorCount()) {
				imageFd = requestMessage.extractDescriptorAtIndex(callStruct->body.image);
			}
			offset = callStruct->body.offset;
			size = callStruct->body.size;
			imgHeader = callStruct->body.header;
		}
		if (!process) {
			if (imageFd >= 0) {
				::close(imageFd);
			}
			sendMainImageCommitReply(requestMessage.address(), -ESRCH, 0, 0, 0, 0);
			return nullptr;
		}
		const bool callerMain = thread &&
			thread->process() == process &&
			thread->id() == process->id() &&
			header->pid == process->nsid() &&
			header->tid == header->pid &&
			descriptorShapeValid;
		MainImageCommitJob job;
		job.process = std::move(process);
		job.replyAddr = requestMessage.address();
		job.imageFd = imageFd;
		job.callerMain = callerMain;
		job.offset = offset;
		job.size = size;
		job.header = imgHeader;
		job.linuxPid = job.process->id();
		job.darwinPid = job.process->nsid();
		getMainImageCommitPool().enqueue(std::move(job));
		return nullptr;
	}

	if (header->number == dserver_callnum_csops_status) {
		const size_t msgSize = requestMessage.data().size();
		const bool requestShapeValid =
			(msgSize == sizeof(dserver_rpc_call_csops_status_t)) &&
			(requestMessage.descriptorCount() == 0);
		CsopsStatusJob job;
		job.caller = std::move(process);
		job.thread = std::move(thread);
		job.replyAddr = requestMessage.address();
		job.requestShapeValid = requestShapeValid;
		job.headerPid = header->pid;
		job.linuxPid = job.caller ? job.caller->id() : requestMessage.pid();
		job.darwinPid = job.caller ? job.caller->nsid() : header->pid;
		if (msgSize >= sizeof(dserver_rpc_call_csops_status_t)) {
			const auto* callStruct = reinterpret_cast<const dserver_rpc_call_csops_status_t*>(header);
			job.pid = callStruct->body.pid;
			job.operation = callStruct->body.operation;
			job.output = callStruct->body.output;
			job.usersize = callStruct->body.usersize;
			job.audit = callStruct->body.audit;
			job.withAudit = callStruct->body.with_audit;
		}
		getCsopsStatusPool().enqueue(std::move(job));
		return nullptr;
	}

	if (callLog.isEnabled(DarlingServer::Log::Type::Debug)) {
		auto pidString = (process) ? (std::to_string(process->id()) + " (" + std::to_string(process->nsid()) + ")") : (std::to_string(header->pid) + " (-1)");
		auto tidString = (thread) ? (std::to_string(thread->id()) + " (" + std::to_string(thread->nsid()) + ")") : (std::to_string(header->tid) + " (-1)");
		callLog.debug() << "Received call #" << header->number << " (" << dserver_callnum_to_string(header->number) << ") from PID " << pidString << ", TID " << tidString << callLog.endLog;
	}

	if (header->number == dserver_callnum_s2c) {
		// this is an S2C reply

		thread->_s2cReceiveReply(std::move(requestMessage));
		return nullptr;
	} else if (header->number == dserver_callnum_push_reply) {
		// this is a reply push
		// (used to send interrupted replies back to the server)

		auto pushReplyCall = reinterpret_cast<const dserver_rpc_call_push_reply_t*>(requestMessage.data().data());
		Message replyToSave(pushReplyCall->reply_size, 0);

		// extract the reply-push synchronization pipe
		// owned here so it is closed on every exit; the client is blocked on the read end and EOF releases it
		const size_t pushDescCount = requestMessage.descriptorCount();
		if (pushDescCount == 0) {
			throw std::runtime_error("Failed to extract reply-push synchronization pipe");
		}
		FD pipeDesc(requestMessage.extractDescriptorAtIndex(pushDescCount - 1));
		char tmp = 1;

		if (!pipeDesc) {
			throw std::runtime_error("Failed to extract reply-push synchronization pipe");
		}

		if (!process->readMemory(pushReplyCall->reply, replyToSave.data().data(), pushReplyCall->reply_size)) {
			throw std::runtime_error("Failed to read client-pushed reply body");
		}

		replyToSave.replaceDescriptors(requestMessage.descriptors());
		requestMessage.replaceDescriptors({});

		replyToSave.setAddress(requestMessage.address());

		bool pending = false;
		{
			std::unique_lock lock(thread->_rwlock);
			// the client can push more than one reply: e.g. when a signal arrives while it waits for the reply to
			// interrupt_exit, the new interrupt_enter sees both that reply and the reply to the call the first signal
			// interrupted (sent after interrupt_exit). all of them are kept, in order.
			// the client pushes replies only while it waits for the reply to its latest interrupt_enter, so they belong to
			// that interrupt. if we haven't started handling it yet, keep them for it.
			if ((thread->_pendingCall && thread->_pendingCall->number() == Call::Number::InterruptEnter) || !thread->_pendingInterrupts.empty()) {
				// this means the client got interrupted after we had already sent a reply for the interrupted call,
				// the client saw this unexpected reply while waiting for interrupt_enter to respond and sent it back to us,
				// and we received both calls (interrupt_enter and push_reply) at the same time.
				// the interrupt_enter can also still be queued behind the call that sent the reply (see `Thread::setPendingCall`):
				// the call has replied, but the interrupt is only scheduled once the call's microthread returns. the reply must
				// not go to an interrupt that is already being handled: with none, it would be dropped (and the client would
				// wait for it forever); for a nested interrupt, it would only be sent once the outer interrupt exits.
				thread->_recordReply("save-pending", &replyToSave);
				thread->_pendingSavedReplies.push_back(std::move(replyToSave));
				pending = true;
			} else {
				if (thread->_interrupts.empty()) {
					throw std::runtime_error("Client tried to push reply outside of interrupt");
				}
				thread->_recordReply("save-client", &replyToSave);
				thread->_interrupts.top().savedReplies.push_back(std::move(replyToSave));
			}
		}

		callLog.debug() << *thread << ": Saved client-pushed reply (" << (pending ? "pending" : "normal") << ")" << callLog.endLog;

		// write a byte to the pipe so the caller can continue
		write(pipeDesc.fd(), &tmp, sizeof(tmp));

		return nullptr;
	}

	// Older signal messages end at float_state. Only this exact prefix
	// can omit the optional exception state in extended headers.
	constexpr size_t signalPrefix = offsetof(dserver_rpc_call_sigprocess_t, body.float_state) + sizeof(uint64_t);
	if (header->number == dserver_callnum_sigprocess && requestMessage.data().size() == signalPrefix &&
	    signalPrefix < sizeof(dserver_rpc_call_sigprocess_t)) {
		requestMessage.data().resize(sizeof(dserver_rpc_call_sigprocess_t), 0);
		header = reinterpret_cast<dserver_rpc_callhdr_t*>(requestMessage.data().data());
	}

	uint32_t rpcRingOffer = 0;
	if (header->number == dserver_callnum_host_self_trap &&
		requestMessage.data().size() == sizeof(dserver_rpc_call_host_self_trap_t) + sizeof(dserver_rpc_ring_offer) &&
		requestMessage.descriptors().empty()) {
		dserver_rpc_ring_offer offer;
		memcpy(&offer, requestMessage.data().data() + sizeof(dserver_rpc_call_host_self_trap_t), sizeof(offer));
		if (offer.magic == DSERVER_RPC_RING_MAGIC &&
			(offer.version == DSERVER_RPC_RING_VERSION || offer.version == DSERVER_RPC_RING_FUTEX_VERSION)) {
			rpcRingOffer = offer.version;
		}
	}

	// finally, let's construct the call class

    const bool isCsopsStatus = header->number == dserver_callnum_csops_status;
    const bool statusShape = isCsopsStatus && requestMessage.data().size() == sizeof(dserver_rpc_call_csops_status_t) &&
        requestMessage.descriptorCount() == 0;
    if (isCsopsStatus && requestMessage.data().size() < sizeof(dserver_rpc_call_csops_status_t)) {
        auto savedHeader = *header;
        requestMessage.data().resize(sizeof(dserver_rpc_call_csops_status_t), 0);
        header = reinterpret_cast<dserver_rpc_callhdr_t*>(requestMessage.data().data());
        *header = savedHeader;
    }
    const bool isMainImageCommit = header->number == dserver_callnum_main_image_commit;
    if (isMainImageCommit && requestMessage.data().size() < sizeof(dserver_rpc_call_main_image_commit_t)) {
        auto savedHeader = *header;
        requestMessage.data().resize(sizeof(dserver_rpc_call_main_image_commit_t), 0);
        header = reinterpret_cast<dserver_rpc_callhdr_t*>(requestMessage.data().data());
        *header = savedHeader;
        reinterpret_cast<dserver_rpc_call_main_image_commit_t*>(header)->body.image = -1;
    }
    bool mainDescriptorShape = false;
    if (header->number == dserver_callnum_main_image_commit &&
            requestMessage.data().size() == sizeof(dserver_rpc_call_main_image_commit_t)) {
        auto body = reinterpret_cast<dserver_rpc_call_main_image_commit_t*>(header);
        mainDescriptorShape = requestMessage.descriptorCount() == 1 && body->body.image == 0;
    }
	#define CALL_CASE(_callName, _className) \
		case dserver_callnum_ ## _callName: { \
			if (requestMessage.data().size() < sizeof(dserver_rpc_call_ ## _callName ## _t)) { \
				throw std::invalid_argument("Message buffer was too small for dserver_call_" #_callName "_t"); \
			} \
			result = std::make_shared<_className>(thread, reinterpret_cast<dserver_rpc_call_ ## _callName ## _t*>(header), std::move(requestMessage)); \
		} break;

	switch (header->number) {
		DSERVER_CONSTRUCT_CASES

		default:
			throw std::invalid_argument("Invalid call number");
	}

	#undef CALL_CASE
	if (header->number == dserver_callnum_mach_msg_overwrite &&
	    requestMessage.data().size() >= sizeof(dserver_rpc_call_mach_msg_overwrite_t) + sizeof(XsimMachInlineReqMeta)) {
		XsimMachInlineReqMeta meta{};
		std::memcpy(&meta,
		            requestMessage.data().data() + sizeof(dserver_rpc_call_mach_msg_overwrite_t),
		            sizeof(meta));
		if (meta.magic == InlineMachMsgState::kMagic &&
		    meta.send_inline_len <= InlineMachMsgState::kMaxBytes &&
		    meta.recv_inline_cap <= InlineMachMsgState::kMaxBytes &&
		    requestMessage.data().size() == sizeof(dserver_rpc_call_mach_msg_overwrite_t) + sizeof(XsimMachInlineReqMeta) + meta.send_inline_len) {
			const auto* callReq = reinterpret_cast<const dserver_rpc_call_mach_msg_overwrite_t*>(header);
			auto* machCall = static_cast<Call::MachMsgOverwrite*>(result.get());
			auto& st = machCall->mutableInlineMachState();
			st.active = true;
			st.recvWrittenEnd = 0;
			if (meta.send_inline_len > 0) {
				st.sendValid = true;
				st.sendBase = static_cast<uintptr_t>(callReq->body.msg);
				st.sendLen = meta.send_inline_len;
				std::memcpy(st.sendBuf,
				            requestMessage.data().data() + sizeof(dserver_rpc_call_mach_msg_overwrite_t) + sizeof(XsimMachInlineReqMeta),
				            meta.send_inline_len);
			}
			if (meta.recv_inline_cap > 0) {
				const uint64_t rcvPtr = (callReq->body.rcv_msg != 0) ? callReq->body.rcv_msg : callReq->body.msg;
				if (rcvPtr != 0) {
					st.recvActive = true;
					st.recvBase = static_cast<uintptr_t>(rcvPtr);
					st.recvCap = meta.recv_inline_cap;
				}
			}
			Call::recordInlineMachEligible();
		}
	}
    result->_filesystemCaller = process;
    result->_filesystemShape = false;

    result->_authenticatedProcess = process;
    result->_requestShapeValid = statusShape;
    if (isMainImageCommit) {
        result->_descriptorShapeValid = mainDescriptorShape;
    }
	result->_rpcRingOffer = rpcRingOffer;
	if (thread) {
		try {
			if (requestMessage.receivedAt) result->profile.decoded(requestMessage.receivedAt, RpcProfile::now());
			thread->setPendingCall(result);
		} catch (const std::runtime_error&) {
			// No slot belongs to this request. Reply directly without
			// deactivating the RPC that is actually running.
			result->markArmingRefused();
			result->sendBasicReply(-EAGAIN);
			return nullptr;
		}
		return result;
	} else {
		Thread::kernelAsync([result]() {
			result->processCall();
		});
		return nullptr;
	}
};

bool DarlingServer::Call::submitRingRequest(const std::shared_ptr<Thread>& thread,
	const std::shared_ptr<RpcRingLane>& lane, dserver_rpc_callhdr_t header)
{
	auto process = thread->process();
	if (!process) {
		return false;
	}
	header.pid = process->nsid();
	header.tid = thread->nsid();
	header.architecture = static_cast<dserver_rpc_architecture_t>(process->architecture());

	std::shared_ptr<Call> call;
	switch (header.number) {
		case dserver_callnum_host_self_trap: {
			dserver_rpc_call_host_self_trap_t request{};
			request.header = header;
			call = std::make_shared<HostSelfTrap>(thread, &request, Message(0, 0));
			break;
		}
		case dserver_callnum_thread_self_trap: {
			dserver_rpc_call_thread_self_trap_t request{};
			request.header = header;
			call = std::make_shared<ThreadSelfTrap>(thread, &request, Message(0, 0));
			break;
		}
		default:
			return false;
	}
	call->_rpcRingReply = lane;
	if (!thread->armRingCall(call, lane)) {
		return false;
	}
	Server::sharedInstance().dispatchRingCall(thread);
	return true;
}

DarlingServer::Call::Call(std::shared_ptr<Thread> thread, Address replyAddress, dserver_rpc_callhdr_t* callHeader):
	_thread(thread),
	_replyAddress(replyAddress),
	_header(*callHeader)
	{};

DarlingServer::Call::~Call() {};

std::shared_ptr<DarlingServer::Thread> DarlingServer::Call::thread() const {
	return _thread.lock();
};

void DarlingServer::Call::sendBasicReply(int resultCode) {
	throw std::runtime_error("This call cannot send a basic reply");
};

void DarlingServer::Call::sendBSDReply(int resultCode, uint32_t returnValue) {
	throw std::runtime_error("This call cannot send a BSD reply");
};

bool DarlingServer::Call::isXNUTrap() const {
	return false;
};

bool DarlingServer::Call::isBSDTrap() const {
	return false;
};

void DarlingServer::Call::sendReply(Message&& reply) {
    SavedReplyCapture::recordUnowned(reply);
	Server::sharedInstance().sendMessage(std::move(reply));
};

void DarlingServer::Call::sendReplyRaw(const Address& address, const void* data, size_t size) {
	SavedReplyCapture::recordUnownedRaw(address, data, size);
	Server::sharedInstance().sendRawReply(address, data, size);
};

void DarlingServer::Call::recordInlineMachEligible() {
	auto& stats = getCallStats();
	if (__builtin_expect(stats.enabled, 0)) {
		stats.inline_mach_eligible.fetch_add(1, std::memory_order_relaxed);
	}
};

void DarlingServer::Call::recordInlineMachSendHit() {
	auto& stats = getCallStats();
	if (__builtin_expect(stats.enabled, 0)) {
		stats.inline_mach_send_hits.fetch_add(1, std::memory_order_relaxed);
	}
};

void DarlingServer::Call::recordInlineMachRecvHit() {
	auto& stats = getCallStats();
	if (__builtin_expect(stats.enabled, 0)) {
		stats.inline_mach_recv_hits.fetch_add(1, std::memory_order_relaxed);
	}
};

void DarlingServer::Call::recordInlineMachRecvFlush() {
	auto& stats = getCallStats();
	if (__builtin_expect(stats.enabled, 0)) {
		stats.inline_mach_recv_flushes.fetch_add(1, std::memory_order_relaxed);
	}
};

void DarlingServer::Call::sendInlineMachReply(const std::shared_ptr<Call>& self, InlineMachMsgState& state, int resultCode) {
	const uint16_t recvLen = state.recvActive ? state.recvWrittenEnd : 0;
	uint8_t out[sizeof(XsimMachInlineReplyHdr) + InlineMachMsgState::kMaxBytes];
	XsimMachInlineReplyHdr hdr{};
	hdr.base.header.number = dserver_callnum_mach_msg_overwrite;
	hdr.base.header.code = resultCode;
	hdr.magic = InlineMachMsgState::kMagic;
	hdr.recv_inline_len = recvLen;
	hdr.reserved = 0;
	std::memcpy(out, &hdr, sizeof(hdr));
	if (recvLen > 0) {
		std::memcpy(out + sizeof(hdr), state.recvBuf, recvLen);
	}
	const size_t totalLen = sizeof(hdr) + recvLen;
	if (auto thread = _thread.lock()) {
		thread->pushCallReplyRaw(self, _replyAddress, out, totalLen);
	} else {
		Call::sendReplyRaw(_replyAddress, out, totalLen);
	}
};

//
// call processing
//

/*
 *
 * A note about RPC wrappers:
 *
 * The auto-generated RPC wrappers provide both client-side wrappers as well as server-side wrappers.
 * The server-side wrappers automatically handle a few things like replies and descriptors.
 *
 * Replies:
 * The RPC wrappers provide a custom `_sendReply` method specific to each call class.
 * This method takes the result/status code as its first parameter followed by the return parameters
 * specified in the call interface. When a call is done processing, it simply calls `_sendReply` with the necessary
 * parameters and the RPC wrappers will take care of setting up the message and loading it onto the reply queue
 * for the server to send it out.
 *
 * Descriptors:
 * The RPC wrappers automatically handle ownership of descriptors, both incoming and outgoing.
 *
 * Incoming descriptors are extracted from the message and ownership is moved into the call instance.
 * The call processing code can use the descriptor however it likes while the call instance is still alive.
 * If it would like to move ownership out of the call instance, it can set the descriptor in the `_body` to `-1`.
 * Descriptors still left in the `_body` when the call instance is destroyed are automatically closed.
 *
 * Ownership of outgoing descriptors is passed into the reply message. In other words, when a descriptor
 * is given to `_sendReply`, the call instance loses ownership of that descriptor. If the call instance
 * would like to retain ownership, it should `dup()` the descriptor and pass the `dup()`ed descriptor to `_sendReply` instead.
 *
 */

void DarlingServer::Call::CsopsStatus::processCall() {
    int code = -3;
    auto caller = _authenticatedProcess.lock();
    auto thread = _thread.lock();
    if (!_requestShapeValid) code = -22;
    else if (caller && thread && thread->process() == caller && _header.pid == caller->nsid())
        code = Process::codeSigningStatus(caller, _body.pid, _body.operation, _body.output,
            _body.usersize, _body.audit, _body.with_audit);
    _sendReply(code);
}

void DarlingServer::Call::MainImageCommit::processCall() {
    FD descriptor(_body.image);
    _body.image = -1;
    uint64_t epoch = 0;
    uint32_t pid = 0, version = 0;
    int code = -ESRCH;
    uint32_t closed = 0;
    if (auto process = _authenticatedProcess.lock()) {
        auto thread = _thread.lock();
        bool callerMain = thread && thread->process() == process && thread->id() == process->id() &&
            _header.pid == process->nsid() && _header.tid == _header.pid && _descriptorShapeValid;
        code = process->commitMainImage(descriptor.extract(), callerMain,
            _body.offset, _body.size, _body.header, epoch, pid, version);
        closed = 1;
    }
    _sendReply(code, epoch, pid, version, closed);
}

void DarlingServer::Call::Checkin::processCall() {
	// the Call instance creation already took care of registering the process and thread.

	int code = 0;

    if (auto thread = _thread.lock()) {
        auto process = _authenticatedProcess.lock();
        if (process && thread->process() == process && _header.pid == process->nsid()) {
            // Only the SCM-authenticated owner can retire its old policy.
            code = process->notifyCheckin(static_cast<Process::Architecture>(_header.architecture),
                _header.tid == _header.pid && thread->id() == process->id(), _body.is_fork);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

using SpawnPorts = std::unique_ptr<dtape_spawn_port_actions_t, decltype(&dtape_spawn_port_actions_destroy)>;

// Prepares the replacement of the program in `process` and watches the pipe that tells how execve() ended.
// `portActions`, when given, belong to the process as soon as the replacement is prepared.
static int checkOutForExec(dtape_thread_t* thread,
		const std::shared_ptr<DarlingServer::Process>& process, int& pipe, bool managed,
		uintptr_t path, uint64_t pathSize, std::optional<DarlingServer::Process::SpawnExecOptions> options,
		uint64_t& transaction, SpawnPorts* portActions = nullptr) {
	using namespace DarlingServer;

	// The path of the new program: others may ask for it as soon as the image is replaced,
	// which is before the loader of the new program can say anything.
	std::string executablePath;
	if (pathSize > PATH_MAX) {
		return -ENAMETOOLONG;
	}
	if (pathSize > 0) {
		int error = 0;
		executablePath.resize(pathSize);
		if (!process->readMemory(path, executablePath.data(), executablePath.size(), &error)) {
			return -error;
		}
	}

	int flags = fcntl(pipe, F_GETFL);
	if (flags < 0 || fcntl(pipe, F_SETFL, flags | O_NONBLOCK) < 0) {
		return -errno;
	}

	auto fd = std::make_shared<FD>(pipe);
	pipe = -1; // the shared FD owns the incoming descriptor

	struct xsim_credentials execCredential{};
	bool execOverride = dtape_thread_credential_override(thread, &execCredential);
	int code = process->prepareExec(managed, transaction, fd, execOverride ? &execCredential : nullptr,
		std::move(executablePath), std::move(options));
	if (code != 0) {
		return code;
	}
	if (portActions) {
		portActions->release(); // the prepared replacement owns them until it is committed or cancelled
	}

	std::weak_ptr<Process> weakProcess = process;
	int error = 0;
	try {
		Server::sharedInstance().addMonitor(std::make_shared<Monitor>(fd, Monitor::Event::HangUp, false, true,
			[weakProcess, transaction](std::shared_ptr<Monitor> monitor, Monitor::Event) {
				Server::sharedInstance().removeMonitor(monitor);

				// A check-in or a later checkout can drain the same retained FD first.
				// A stale callback only carries its old transaction number.
				if (auto process = weakProcess.lock()) {
					process->execListenerResult(transaction);
				}
			}));
	} catch (const std::system_error& failure) {
		error = failure.code().value();
	} catch (const std::bad_alloc&) {
		error = ENOMEM;
	} catch (const std::length_error&) {
		error = ENOMEM;
	}
	if (error != 0) {
		process->cancelExec(transaction);
	}
	return -error;
}

void DarlingServer::Call::SpawnExecCheckout::processCall() {
	uint64_t generation = 0;
	auto checkout = [&]() -> int {
		if (_body.dataless_policy < -1 || _body.dataless_policy > 1 ||
				(_body.dataless_policy == -1 && !_body.ports_ticket && !_body.requirement_size)) {
			return -EINVAL;
		}
		if (_body.requirement_size &&
				(_body.requirement_size < 2 || _body.requirement_size > DSERVER_LAUNCH_REQUIREMENT_MAX)) {
			return -EINVAL;
		}
		auto thread = _thread.lock();
		auto process = thread ? thread->process() : nullptr;
		if (!process) {
			return -ESRCH;
		}

		Process::SpawnExecOptions options;
		if (_body.requirement_size) {
			std::vector<uint8_t> bytes(_body.requirement_size);
			iovec destination{bytes.data(), bytes.size()};
			iovec source{reinterpret_cast<void*>(static_cast<uintptr_t>(_body.requirement)), bytes.size()};
			ssize_t copied = process_vm_readv(process->id(), &destination, 1, &source, 1, 0);
			if (copied < 0 || static_cast<size_t>(copied) != bytes.size()) {
				return copied < 0 ? -errno : -EFAULT;
			}
			options.launchRequirement = std::move(bytes);
		}
		if (_body.dataless_policy != -1) {
			options.datalessPolicy = _body.dataless_policy == 1;
		}
		SpawnPorts actions(nullptr, dtape_spawn_port_actions_destroy);
		if (_body.ports_ticket) {
			std::unique_lock lock(thread->_rwlock);
			if (thread->_dead) {
				return -ESRCH;
			}
			if (!thread->_spawnPorts || thread->_spawnPorts->ticket != _body.ports_ticket) {
				return -ENOENT;
			}
			actions.reset(thread->_takeSpawnPortsLocked());
			options.portActions = actions.get();
		}

		int code = checkOutForExec(thread->_dtapeThread, process, _body.exec_listener_pipe, true, _body.executable_path,
			_body.executable_path_size, options, generation, &actions);
		if (code == 0) {
			std::unique_lock lock(thread->_rwlock);
			actions.reset(thread->_takeSpawnPortsLocked());
		}
		return code;
	};
	int code = checkout();
	_sendReply(code, generation);
};

void DarlingServer::Call::SpawnExecCancel::processCall() {
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			process->cancelExec(_body.generation);
			_sendReply(0);
			return;
		}
	}
	_sendReply(-ESRCH);
};

// Read through the recorded proc directory rather than reopening a numeric PID or TID.
// The directory continues to refer to the same Linux task if its ID is reused.
static std::optional<pid_t> liveProcParent(int procDirectory) {
	if (procDirectory < 0) {
		return std::nullopt;
	}
	DarlingServer::FD stat(openat(procDirectory, "stat", O_RDONLY | O_CLOEXEC));
	if (!stat) {
		return std::nullopt;
	}

	char buffer[512];
	ssize_t bytes;
	do {
		bytes = read(stat.fd(), buffer, sizeof(buffer) - 1);
	} while (bytes < 0 && errno == EINTR);
	if (bytes <= 0) {
		return std::nullopt;
	}
	buffer[bytes] = '\0';

	// comm is parenthesized and can itself contain parentheses.
	const char* fields = std::strrchr(buffer, ')');
	char state;
	pid_t parent;
	if (!fields || std::sscanf(fields + 1, " %c %d", &state, &parent) != 2 ||
	    state == 'Z' || state == 'X' || state == 'x') {
		return std::nullopt;
	}
	return parent;
}

void DarlingServer::Call::SpawnPortsPrepare::processCall() {
	uint64_t ticket = 0;
	auto prepare = [&]() -> int {
		// A 16 KiB Darwin port-action block holds at most 682 action records.
		std::array<uint32_t, 682> names;
		if (_body.bootstrap_count > names.size() || _body.registered_count > names.size() - _body.bootstrap_count ||
				(_body.bootstrap_count == 0 && _body.registered_count == 0)) {
			return -EINVAL;
		}
		const uint32_t count = _body.bootstrap_count + _body.registered_count;
		const size_t size = count * sizeof(names[0]);
		if (_body.names == 0 || _body.names > UINTPTR_MAX - (size - 1)) {
			return -EFAULT;
		}

		auto thread = _thread.lock();
		auto process = thread ? thread->process() : nullptr;
		if (!process || process->isDead() || thread->id() <= 0 || process->procDirectory() < 0) {
			return -ESRCH;
		}
		auto threadPath = "task/" + std::to_string(thread->id());
		FD origin(openat(process->procDirectory(), threadPath.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
		if (!liveProcParent(origin.fd())) {
			return -ESRCH;
		}

		// Unlike Process::readMemory, require a complete snapshot before interpreting any names.
		iovec local{names.data(), size};
		iovec remote{reinterpret_cast<void*>(static_cast<uintptr_t>(_body.names)), size};
		ssize_t bytes = process_vm_readv(process->id(), &local, 1, &remote, 1, 0);
		if (bytes < 0) {
			return -errno;
		}
		if (static_cast<size_t>(bytes) != size) {
			return -EFAULT;
		}

		dtape_spawn_port_actions_t* actions;
		int code = dtape_spawn_port_actions_prepare(names.data(), _body.bootstrap_count,
			_body.registered_count, &actions);
		if (code != 0) {
			return code;
		}
		SpawnPorts prepared(actions, dtape_spawn_port_actions_destroy);

		uint64_t candidate;
		do {
			do {
				bytes = getrandom(&candidate, sizeof(candidate), 0);
			} while (bytes < 0 && errno == EINTR);
			if (bytes != static_cast<ssize_t>(sizeof(candidate))) {
				return bytes < 0 ? -errno : -EIO;
			}
		} while (candidate == 0);

		std::unique_lock lock(thread->_rwlock);
		if (thread->_dead) {
			return -ESRCH;
		}
		if (thread->_spawnPorts) {
			return -EBUSY;
		}
		thread->_spawnPorts.emplace(Thread::PendingSpawnPorts{
			candidate, prepared.release(), process->id(), std::move(origin),
		});
		ticket = candidate;
		return 0;
	};
	int result = prepare();
	_sendReply(result, ticket);
};

void DarlingServer::Call::SpawnPortsApply::processCall() {
	auto apply = [&]() -> int {
		if (_body.parent_tid <= 0 || _body.ticket == 0) {
			return -EINVAL;
		}
		auto childThread = _thread.lock();
		auto child = childThread ? childThread->process() : nullptr;
		auto maybeOrigin = threadRegistry().lookupEntryByNSID(_body.parent_tid);
		auto origin = maybeOrigin ? *maybeOrigin : nullptr;
		if (!child || !origin) {
			return -ESRCH;
		}
		if (childThread->nsid() != child->nsid()) {
			return -EPERM;
		}
		const auto reportedParent = liveProcParent(child->procDirectory());
		if (!reportedParent) {
			return -ESRCH;
		}
		SpawnPorts actions(nullptr, dtape_spawn_port_actions_destroy);
		std::unique_lock childLock(child->_rwlock);
		if (child->_dead) {
			return -ESRCH;
		}
		if (!child->_spawnPortsEligible) {
			return -EPERM;
		}
		{
			std::unique_lock originLock(origin->_rwlock);
			if (origin->_dead) {
				return -ESRCH;
			}
			auto& prepared = origin->_spawnPorts;
			if (!prepared || prepared->ticket != _body.ticket) {
				return -ENOENT;
			}
			if (*reportedParent != prepared->originPID) {
				return -EPERM;
			}
			if (!liveProcParent(prepared->origin.fd())) {
				return -ESRCH;
			}
			actions.reset(origin->_takeSpawnPortsLocked());
		}

		int result = dtape_spawn_port_actions_apply(child->_dtapeTask, actions.get());
		if (result == 0) {
			child->_spawnPortsEligible = false;
		}
		return result;
	};
	_sendReply(apply());
};

void DarlingServer::Call::SpawnPortsCancel::processCall() {
	auto cancel = [&]() -> int {
		if (_body.ticket == 0) {
			return -EINVAL;
		}
		auto thread = _thread.lock();
		if (!thread) {
			return -ESRCH;
		}
		SpawnPorts actions(nullptr, dtape_spawn_port_actions_destroy);
		{
			std::unique_lock lock(thread->_rwlock);
			if (!thread->_spawnPorts) {
				return 0; // the child already consumed it, or teardown discarded it
			}
			if (thread->_spawnPorts->ticket != _body.ticket) {
				return -ENOENT;
			}
			actions.reset(thread->_takeSpawnPortsLocked());
		}
		return 0;
	};
	_sendReply(cancel());
};

void DarlingServer::Call::Checkout::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.exec_listener_pipe >= 0) {
				uint64_t transaction;
				code = checkOutForExec(thread->_dtapeThread, process, _body.exec_listener_pipe, _body.executing_macho,
					_body.executable_path, _body.executable_path_size, std::nullopt, transaction);
				if (code == 0) {
					dtape_spawn_port_actions_t* pending;
					{
						std::unique_lock lock(thread->_rwlock);
						pending = thread->_takeSpawnPortsLocked();
					}
					dtape_spawn_port_actions_destroy(pending);
				}
			} else {
				thread->notifyDead();

				// if this was the last thread in the process, it'll be automatically unregistered
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	// clear the thread pointer so that the reply will be sent directly through the server
	// (otherwise, we would attempt to send it through the thread, which is now dead)
	auto replyingThread = _thread.lock();
	auto completedCheckout = shared_from_this();
	_thread.reset();

	_sendReply(code);
	// The direct checkout reply bypasses pushCallReply and its normal deactivation.
	// Finish this exact call so a dead thread can retire after the worker returns.
	if (replyingThread) replyingThread->deactivateCall(completedCheckout);
};

void DarlingServer::Call::VchrootPath::processCall() {
	int code = 0;
	size_t fullLength = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.buffer_size > 0) {
				auto path = process->vchrootPath();
				auto tmpstr = path.substr(0, _body.buffer_size - 1);
				auto len = std::min(tmpstr.length() + 1, _body.buffer_size);

				fullLength = path.length();

				if (!process->writeMemory(_body.buffer, tmpstr.c_str(), len, &code)) {
					// writeMemory returns a positive error code, but we want a negative one
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, fullLength);
};

// A miss must leave both the request and its reply untouched. The scheduler
// retains this active call and enters processCall on a fresh stack in that case.
bool DarlingServer::Call::tryProcessCallInline(Thread* thread, Call* call) {
	int code = 0;
	switch (call->number()) {
		case Number::SemaphoreWait:
			if (!dtape_semaphore_try(static_cast<SemaphoreWait*>(call)->_body.wait_name, false)) return false;
			break;
		case Number::SemaphoreSignal:
			if (!dtape_semaphore_try(static_cast<SemaphoreSignal*>(call)->_body.signal_name, true)) return false;
			break;
		case Number::MachPortDeallocate: {
			const auto& body = static_cast<MachPortDeallocate*>(call)->_body;
			if (!dtape_try_port_refs(body.target, body.name, 0 /* MACH_PORT_RIGHT_SEND */, -1)) return false;
			break;
		}
		case Number::MachPortModRefs: {
			const auto& body = static_cast<MachPortModRefs*>(call)->_body;
			if (!dtape_try_port_refs(body.target, body.name, body.right, body.delta)) return false;
			break;
		}
		case Number::MachPortType: {
			const auto& body = static_cast<MachPortType*>(call)->_body;
			if (!dtape_try_port_type(body.target, body.name, body.ptype, &code)) return false;
			break;
		}
		case Number::TaskSelfTrap:
		case Number::ThreadSelfTrap:
		case Number::HostSelfTrap: {
			const auto n = call->number();
			uint32_t name;
			if (!dtape_try_self(n == Number::TaskSelfTrap ? DTAPE_SELF_TASK :
			    n == Number::ThreadSelfTrap ? DTAPE_SELF_THREAD : DTAPE_SELF_HOST, &name)) return false;
			if (n == Number::TaskSelfTrap) static_cast<TaskSelfTrap*>(call)->_sendReply(0, name);
			else if (n == Number::ThreadSelfTrap) static_cast<ThreadSelfTrap*>(call)->_sendReply(0, name);
			else static_cast<HostSelfTrap*>(call)->_sendReply(0, name);
			return true;
		}
		case Number::Sandbox:
			return processSandbox(*static_cast<Sandbox*>(call), true);
		case Number::SetThreadHandles:
		case Number::Watchports: {
			auto process = thread->process();
			if (!process || process->nsid() != call->_header.pid) return false;
			std::unique_lock lock(process->_rwlock, std::try_to_lock);
			if (!lock || process->_dead || process->_pendingReplacement || !process->_dtapeTask) return false;
			if (call->number() == Number::SetThreadHandles) {
				const auto& body = static_cast<SetThreadHandles*>(call)->_body;
				if (!dtape_try_thread_set_handles(thread->_dtapeThread, body.pthread_handle, body.dispatch_qaddr))
					return false;
				break;
			}
			auto watch = static_cast<Watchports*>(call);
			const auto& body = watch->_body;
			uint64_t value = 0;
			if (!dtape_try_watchports(process->_dtapeTask, thread->_dtapeThread, body.operation,
			    body.token, body.count, body.child_pid, &code, &value)) return false;
			if (body.operation == 5) value |= uint64_t(process->_watchTransactions.size()) << 32;
			lock.unlock();
			watch->_sendReply(code, value);
			return true;
		}
		default:
			if (static_cast<uint32_t>(call->number()) == XSIM_DSERVER_CALLNUM_MACH_PORT_DEALLOCATE_BATCH)
				return static_cast<MachPortDeallocateBatch*>(call)->tryInline();
			return false;
	}
	call->sendBasicReply(code);
	return true;
}

void DarlingServer::Call::TaskSelfTrap::processCall() {
	const auto taskSelfPort = dtape_task_self_trap();
	_sendReply(0, taskSelfPort);
};

void DarlingServer::Call::HostSelfTrap::processCall() {
	const auto hostSelfPort = dtape_host_self_trap();
	static const uint32_t ringVersion = [] {
		const char* value = getenv("DSERVER_RPC_RING");
		if (value && strcmp(value, "2") == 0) {
			return DSERVER_RPC_RING_FUTEX_VERSION;
		}
		return value && strcmp(value, "1") == 0 ? DSERVER_RPC_RING_VERSION : 0U;
	}();
	if (_rpcRingOffer && ringVersion) {
		auto thread = _thread.lock();
		auto process = thread ? thread->process() : nullptr;
		if (process) {
			std::shared_ptr<RpcRingLane> lane;
			std::optional<Message> extendedReply;
			try {
				lane = std::make_shared<RpcRingLane>(thread, process->id(), std::min(ringVersion, _rpcRingOffer));
				if (thread->attachRpcRingLane(lane)) {
					extendedReply.emplace(sizeof(dserver_rpc_reply_host_self_trap_t), 2);
					extendedReply->setAddress(_replyAddress);
					auto* body = reinterpret_cast<dserver_rpc_reply_host_self_trap_t*>(extendedReply->data().data());
					body->header.number = dserver_callnum_host_self_trap;
					body->header.code = 0;
					body->body.port_name = hostSelfPort;
					lane->attach(*extendedReply);
				}
			} catch (const std::exception&) {
				if (lane) {
					thread->dropRpcRingLane(lane.get());
				}
				extendedReply.reset();
			}
			if (extendedReply) {
				thread->pushCallReply(shared_from_this(), std::move(*extendedReply));
				return;
			}
		}
	}
	_sendReply(0, hostSelfPort);
};

void DarlingServer::Call::ThreadSelfTrap::processCall() {
	const auto threadSelfPort = dtape_thread_self_trap();
	_sendReply(0, threadSelfPort);
};

void DarlingServer::Call::MachReplyPort::processCall() {
	const auto machReplyPort = dtape_mach_reply_port();
	_sendReply(0, machReplyPort);
};

void DarlingServer::Call::Kprintf::processCall() {
	static auto kprintfLog = Log("kprintf");
	if (!kprintfLog.isEnabled(Log::Type::Info)) {
		_sendReply(0);
		return;
	}
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			char* tmp = (char*)malloc(_body.string_length + 1);

			if (tmp) {
				if (process->readMemory(_body.string, tmp, _body.string_length, &code)) {
					size_t len = _body.string_length;

					// strip trailing whitespace
					while (len > 0 && isspace(tmp[len - 1])) {
						--len;
					}
					tmp[len] = '\0';

					kprintfLog.info() << tmp << kprintfLog.endLog;
				} else {
					// readMemory returns a positive error code, but we want a negative one
					code = -code;
				}

				free(tmp);
			} else {
				code = -ENOMEM;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::StartedSuspended::processCall() {
	int code = 0;
	bool suspended = false;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (process->stoppedAtStart()) {
				process->setStoppedAtStart(false);
			} else {
				suspended = process->startSuspended();
				process->setStartSuspended(false);
				process->setStoppedAtStart(suspended);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, suspended);
};

void DarlingServer::Call::StoppedAtStart::processCall() {
	int code = 0;
	bool stopped = false;
	std::shared_ptr<Process> targetProcess = nullptr;

	if (_body.target == 0) {
		if (auto thread = _thread.lock()) {
			targetProcess = thread->process();
		}
	} else if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		targetProcess = *maybeTargetProcess;
	}

	if (targetProcess) {
		stopped = targetProcess->stoppedAtStart();
	} else {
		code = -ESRCH;
	}

	_sendReply(code, stopped);
};

void DarlingServer::Call::DatalessMaterialization::processCall() {
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.set) {
				process->setDatalessMaterialization(_body.allow);
				_sendReply(0, _body.allow);
			} else {
				_sendReply(0, process->datalessMaterialization());
			}
			return;
		}
	}

	_sendReply(-ESRCH, false);
};

void DarlingServer::Call::TakeSigexcStop::processCall() {
	int code = 0;
	int32_t signal = 0;

	if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		auto targetProcess = *maybeTargetProcess;
		std::shared_ptr<Process> caller;

		if (auto thread = _thread.lock()) {
			caller = thread->process();
		}

		if (caller && caller == targetProcess->tracerProcess()) {
			int bsdSignal = 0;
			std::shared_lock lock(targetProcess->_rwlock);

			// a process that is being torn down has no task any more
			if (!targetProcess->_dtapeTask) {
				code = -ESRCH;
			} else if (dtape_task_take_sigexc_stop(targetProcess->_dtapeTask, &bsdSignal)) {
				signal = bsdSignal;
			}
		} else {
			code = -EPERM;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, signal);
};

void DarlingServer::Call::GetTracer::processCall() {
	int code = 0;
	int32_t tracer = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (auto tracerProcess = process->tracerProcess()) {
				tracer = tracerProcess->nsid();
			} else {
				// leave `tracer` as 0
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, tracer);
};

void DarlingServer::Call::Uidgid::processCall() {
	int code = 0;
	int uid = -1;
	int gid = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			// HACK
			// we shouldn't need to access _dtapeTask; Process should provide a method for this (but it doesn't yet because i'm not sure how to make that API feel at-home in C++)
			code = dtape_task_uidgid(process->_dtapeTask, _body.new_uid, _body.new_gid, &uid, &gid);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, uid, gid);
};

void DarlingServer::Call::SetThreadHandles::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		thread->setThreadHandles(_body.pthread_handle, _body.dispatch_qaddr);
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::Vchroot::processCall() {
	int code = 0;

	// TODO: wrap all `processCall` calls in try-catch like this
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				// Allocation must succeed before consuming the call-owned fd.
				// Detach it before the setter can throw during preparation.
				auto directory = std::make_shared<FD>(_body.directory_fd);
				_body.directory_fd = -1;
				process->setVchrootDirectory(std::move(directory));
			} else {
				code = -ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} catch (const std::system_error& err) {
		code = -err.code().value();
	} catch (...) {
		code = std::numeric_limits<int>::min();
	}

	_sendReply(code);
};

void DarlingServer::Call::MldrPath::processCall() {
	int code = 0;
	uint64_t fullLength = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			auto tmpstr = std::string(Config::defaultMldrPath).substr(0, _body.buffer_size - 1);
			auto len = std::min(tmpstr.length() + 1, _body.buffer_size);

			fullLength = process->vchrootPath().length();

			if (!process->writeMemory(_body.buffer, tmpstr.c_str(), len, &code)) {
				// writeMemory returns a positive error code, but we want a negative one
				code = -code;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, fullLength);
};

void DarlingServer::Call::ThreadGetSpecialReplyPort::processCall() {
	_sendReply(0, dtape_thread_get_special_reply_port());
};

void DarlingServer::Call::MkTimerCreate::processCall() {
	_sendReply(0, dtape_mk_timer_create());
};

void DarlingServer::Call::PthreadKill::processCall() {
	int code = 0;

	if (auto targetThread = Thread::threadForPort(_body.thread_port)) {
		try {
			targetThread->sendSignal(_body.signal);
		} catch (std::system_error e) {
			code = -e.code().value();
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::HostPid::processCall() {
	int code = 0;
	int32_t hostPID = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			hostPID = process->id();
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, hostPID);
};

void DarlingServer::Call::PidForHostPid::processCall() {
	int code = 0;
	int32_t pid = 0;

	if (_body.host_pid <= 0) {
		code = -ESRCH;
	} else if (auto maybeProcess = processRegistry().lookupEntryByID(_body.host_pid)) {
		pid = (*maybeProcess)->nsid();
	} else {
		code = -ESRCH;
	}

	_sendReply(code, pid);
};

void DarlingServer::Call::ProcessUidgid::processCall() {
	int code = 0;
	int uid = -1;
	int gid = -1;

	if (auto thread = _thread.lock()) {
		if (thread->process()) {
			if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.pid)) {
				auto targetProcess = *maybeTargetProcess;
				// read-only (-1, -1): the guest credentials the target's audit token
				// carries, which is what XNU reports per process.
				std::shared_lock lock(targetProcess->_rwlock);
				if (targetProcess->_dtapeTask) {
					dtape_task_uidgid(targetProcess->_dtapeTask, -1, -1, &uid, &gid);
				} else {
					code = ESRCH;
				}
			} else {
				// not negated: the target may have exited, as in GetExecutablePath
				code = ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, uid, gid);
}

void DarlingServer::Call::PthreadTestcancel::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (!dtape_thread_pthread_testcancel(thread->_dtapeThread)) {
			code = -EINVAL;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::PthreadCanceled::processCall() {
	int code = 0;

    uint64_t count = xsim_warning_count(Process::currentProcess(), 3);
    if (XsimWarningRate::emit(count))
        callLog.warning() << "TODO: " << __PRETTY_FUNCTION__ << " total=" << count
            << " suppressed=" << (count > 5 ? count - 5 - count/10000 : 0) << callLog.endLog;
	code = -ENOSYS;

	_sendReply(code);
};

void DarlingServer::Call::PthreadMarkcancel::processCall() {
	int code = 0;

	if (auto targetThread = Thread::threadForPort(_body.thread_port)) {
		callLog.warning() << "TODO: " << __PRETTY_FUNCTION__ << callLog.endLog;
		code = -ENOSYS;
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::KqchanMachPortOpen::processCall() {
	int code = 0;
	int socket = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			auto kqchan = std::make_shared<Kqchan::MachPort>(process, _body.port_name, _body.receive_buffer, _body.receive_buffer_size, _body.saved_filter_flags);

			try {
				socket = kqchan->setup();
			} catch (std::system_error e) {
				code = -e.code().value();
			} catch (...) {
				// just report that we couldn't find the port
				code = -ESRCH;
			}

			if (code == 0) {
				process->registerKqchan(kqchan);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, socket);
};

void DarlingServer::Call::KqchanProcOpen::processCall() {
	int code = 0;
	int socket = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			auto kqchan = std::make_shared<Kqchan::Process>(process, _body.pid, _body.flags);

			try {
				socket = kqchan->setup();
			} catch (std::system_error e) {
				code = -e.code().value();
			} catch (...) {
				// just report that we couldn't find the process
				code = -ESRCH;
			}

			if (code == 0) {
				process->registerKqchan(kqchan);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, socket);
};

void DarlingServer::Call::AttributeWatch::processCall() {
	static Xsim::AttributeWatches watches;
	static const int inotify = [] {
		int fd = watches.open();
		if (fd < 0)
			return fd;
		fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
		if (fd < 0)
			return -errno;
		Server::sharedInstance().addMonitor(std::make_shared<Monitor>(std::make_shared<FD>(fd), Monitor::Event::Readable, false, false,
			[](std::shared_ptr<Monitor>, Monitor::Event) { watches.collect(); }));
		return fd;
	}();
	int event = inotify < 0 ? inotify : watches.watch(_body.fd);

	_sendReply(event < 0 ? event : 0, event < 0 ? -1 : event);
};

void DarlingServer::Call::RegisterSharedMemory::processCall() {
	int code = -ESRCH;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.memory < 0) {
				code = -EBADF;
			} else {
				// The task map takes ownership of the received descriptor.
				int memory = _body.memory;
				_body.memory = -1;
				code = -dtape_task_register_shared_memory(process->_dtapeTask, memory,
					_body.address, _body.size);
			}
		}
	}

	_sendReply(code);
};

void DarlingServer::Call::UnregisterSharedMemory::processCall() {
	int code = -ESRCH;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = -dtape_task_unregister_shared_memory(process->_dtapeTask,
				_body.address, _body.size);
		}
	}

	_sendReply(code);
};

void DarlingServer::Call::WorkIntervalCtl::processCall() {
	bool entitled = false;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			auto image = process->codeSigningImage();
			entitled = image && image->mayUseRestrictedWorkIntervals;
		}
	}

	_sendReply(0, dtape_work_interval_ctl(_body.operation, _body.interval, _body.argument, _body.length, entitled));
};

void DarlingServer::Call::WorkIntervalInstance::processCall() {
	_sendReply(0, dtape_work_interval_instance(_body.phase, _body.interval, _body.start, _body.deadline,
		_body.finish, _body.complexity));
};

static DarlingServer::Log systemConfigLog("sysconfig");

// raised once by the first accepted push. every waiter passes the count on when it wakes up,
// so the latch stays raised for later waiters too.
static dtape_semaphore_t* systemConfigLatch(dtape_task_t* kernelTask) {
	static std::once_flag once;
	static dtape_semaphore_t* latch = nullptr;
	std::call_once(once, [kernelTask]() {
		latch = dtape_semaphore_create(kernelTask, 0);
	});
	return latch;
};

void DarlingServer::Call::SetSystemConfig::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			int uid = -1;
			dtape_task_uidgid(process->_dtapeTask, -1, -1, &uid, nullptr);

			// the configuration comes from the root-owned `/Library/Preferences`, so only root may push it.
			// this is checked before the caller's memory is looked at.
			if (uid != 0) {
				code = -EPERM;
			} else if (_body.config_size != sizeof(dserver_system_config_t)) {
				code = -EINVAL;
			} else if (auto latch = systemConfigLatch(Process::kernelProcess()->_dtapeTask); !latch) {
				code = -ENOMEM;
			} else {
				dserver_system_config_t config;
				bool isFirst = false;

				if (!process->readMemory(_body.config, &config, sizeof(config), &code)) {
					// readMemory returns a positive error code, but we want a negative one
					code = -code;
				} else {
					code = SystemConfig::sharedInstance().apply(config, isFirst);
				}

				if (code == 0) {
					systemConfigLog.info() << "Process " << process->id() << " (" << process->nsid() << ") set the system configuration" << systemConfigLog.endLog;
					if (isFirst) {
						dtape_semaphore_up(latch);
					}
				} else {
					systemConfigLog.warning() << "Rejected the system configuration from process " << process->id() << " (" << process->nsid() << "): " << code << systemConfigLog.endLog;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::GetSystemConfig::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.config_size != sizeof(dserver_system_config_t)) {
				code = -EINVAL;
			} else {
				auto config = SystemConfig::sharedInstance().current();
				if (!process->writeMemory(_body.config, &config, sizeof(config), &code)) {
					// writeMemory returns a positive error code, but we want a negative one
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::WaitSystemConfig::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (thread->process()) {
			if (SystemConfig::sharedInstance().current().generation == 0) {
				if (auto latch = systemConfigLatch(Process::kernelProcess()->_dtapeTask); !latch) {
					code = -ENOMEM;
				} else if (dtape_semaphore_down_simple(latch)) {
					// wake up the next waiter (or leave the latch raised for later ones)
					dtape_semaphore_up(latch);
				} else {
					code = -EINTR;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::SetPlatformIdentity::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			int uid = -1;
			dtape_task_uidgid(process->_dtapeTask, -1, -1, &uid, nullptr);

			// the identity comes from the root-owned `/Library/Preferences`, so only root may push it.
			// this is checked before the caller's memory is looked at.
			if (uid != 0) {
				code = -EPERM;
			} else if (_body.identity_size != sizeof(dserver_platform_identity_t)) {
				code = -EINVAL;
			} else {
				dserver_platform_identity_t identity;

				if (!process->readMemory(_body.identity, &identity, sizeof(identity), &code)) {
					// readMemory returns a positive error code, but we want a negative one
					code = -code;
				} else {
					code = PlatformIdentity::sharedInstance().apply(identity, [](const dserver_platform_identity_t& applied) {
						// `host_info()` reports the configured memory size, as `hw.memsize` does
						dtape_host_set_memory_size(applied.memory_size);
					});
				}

				if (code == 0) {
					systemConfigLog.info() << "Process " << process->id() << " (" << process->nsid() << ") set the platform identity" << systemConfigLog.endLog;
				} else {
					systemConfigLog.warning() << "Rejected the platform identity from process " << process->id() << " (" << process->nsid() << "): " << code << systemConfigLog.endLog;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::GetPlatformIdentity::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.identity_size != sizeof(dserver_platform_identity_t)) {
				code = -EINVAL;
			} else {
				auto identity = PlatformIdentity::sharedInstance().current();
				if (!process->writeMemory(_body.identity, &identity, sizeof(identity), &code)) {
					// writeMemory returns a positive error code, but we want a negative one
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::ForkWaitForChild::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (!process->waitForChildAfterFork()) {
				code = -EINTR;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

/* Names the host mapping that holds a guest address as "path+0xfileoffset",
 * or "<anon>" when no file backs it. */
static std::string describeHostMapping(pid_t hostPid, uint64_t address) {
	std::ifstream mapsFile("/proc/" + std::to_string(hostPid) + "/maps");
	std::string line;
	while (std::getline(mapsFile, line)) {
		std::istringstream iss(line);
		std::string range, perms, offStr, dev, inode;
		if (!(iss >> range >> perms >> offStr >> dev >> inode)) {
			continue;
		}
		size_t dash = range.find('-');
		if (dash == std::string::npos) {
			continue;
		}
		uint64_t start = std::stoull(range.substr(0, dash), nullptr, 16);
		uint64_t end = std::stoull(range.substr(dash + 1), nullptr, 16);
		if (address < start || address >= end) {
			continue;
		}
		std::string mapPath;
		std::getline(iss >> std::ws, mapPath);
		if (mapPath.empty()) {
			return "<anon>";
		}
		std::ostringstream ms;
		ms << mapPath << "+0x" << std::hex << (std::stoull(offStr, nullptr, 16) + (address - start));
		return ms.str();
	}
	return "<anon>";
}

/* Reports the mappings that touch a faulting data address: the last mapping
 * that ends at or below it and the first that starts above it, as raw
 * /proc/<pid>/maps lines, so a read that runs off the end of a mapping shows
 * which mapping it was. */
static std::string describeFaultNeighbours(pid_t hostPid, uint64_t address) {
	std::ifstream mapsFile("/proc/" + std::to_string(hostPid) + "/maps");
	std::string line, below = "none", above = "none";
	while (std::getline(mapsFile, line)) {
		size_t dash = line.find('-');
		size_t space = line.find(' ');
		if (dash == std::string::npos || space == std::string::npos || dash > space) {
			continue;
		}
		uint64_t start = strtoull(line.substr(0, dash).c_str(), nullptr, 16);
		uint64_t end = strtoull(line.substr(dash + 1, space - dash - 1).c_str(), nullptr, 16);
		if (end <= address) {
			below = line;
		} else if (start > address) {
			above = line;
			break;
		} else {
			return "contains[" + line + "]";
		}
	}
	return "below[" + below + "] above[" + above + "]";
}

static void logFatalSignalForensics(
	const std::shared_ptr<DarlingServer::Thread>& thread,
	int bsdSignal,
	int linuxSignal,
	int sigCode,
	uintptr_t signalAddress,
	uintptr_t threadStateAddr
) {
	if (bsdSignal != 4 && bsdSignal != 5 && bsdSignal != 6 &&
	    bsdSignal != 8 && bsdSignal != 10 && bsdSignal != 11) {
		return;
	}
	const bool trace = Xsim::frameTraceEnabled();
	if (!trace && !callLog.isEnabled(DarlingServer::Log::Type::Warning)) {
		return;
	}
	try {
		auto process = thread->process();
		if (!process) {
			return;
		}
		const bool arm64 = process->architecture() == DarlingServer::Process::Architecture::ARM64;
		uint64_t regs[Xsim::FatalFrame::kWords] = {};
		if (!threadStateAddr || !process->readMemory(threadStateAddr, regs, Xsim::FatalFrame::bytes(arm64))) {
			return;
		}
		const auto registers = Xsim::FatalFrame::fromThreadState(regs, arm64);
		uint64_t rip = registers.pc;
		uint8_t insn[8] = {};
		size_t insnLen = 0;
		if (rip >= 4096) {
			size_t maxPage = static_cast<size_t>(4096ULL - (rip & 0xfffULL));
			size_t toRead = std::min<size_t>(sizeof(insn), maxPage);
			int memErr = 0;
			if (toRead > 0 && process->readMemory(rip, insn, toRead, &memErr)) {
				insnLen = toRead;
			}
		}
		std::ostringstream bytesHex;
		bytesHex << std::hex << std::setfill('0');
		for (size_t i = 0; i < insnLen; ++i) {
			bytesHex << std::setw(2) << static_cast<unsigned>(insn[i]);
		}
		if (insnLen == 0) {
			bytesHex << "unreadable";
		}
		std::string mapDesc = describeHostMapping(process->id(), rip);
		/* Walk the frame-pointer chain, which has one layout on x86_64 and arm64:
		 * each frame is {caller's frame pointer, return address}. Bounded, and stops at the first unreadable frame,
		 * so the walk never invents a caller. */
		std::ostringstream backtrace;
		uint64_t frame = registers.fp;
		for (unsigned depth = 0; depth < 8 && frame >= 4096 && (frame & 7) == 0; ++depth) {
			uint64_t pair[2] = {};
			if (!process->readMemory(frame, pair, sizeof(pair)) || pair[1] < 4096) {
				break;
			}
			backtrace << (depth ? "," : "") << describeHostMapping(process->id(), pair[1]);
			if (pair[0] <= frame) {
				break;
			}
			frame = pair[0];
		}
		std::ostringstream msg;
		msg << "XSIM_FATAL_SIGNAL pid=" << process->id() << "(" << process->nsid() << ")"
		    << " tid=" << thread->id() << "(" << thread->nsid() << ")"
		    << " phase=entry bsd=" << bsdSignal
		    << " linux=" << linuxSignal
		    << " code=" << sigCode
		    << " addr=0x" << std::hex << static_cast<uint64_t>(signalAddress)
		    << registers.registers(regs)
		    << " bytes=" << bytesHex.str()
		    << " map=" << mapDesc
		    << " fault_maps=" << describeFaultNeighbours(process->id(), static_cast<uint64_t>(signalAddress))
		    << " bt=" << (backtrace.str().empty() ? "unavailable" : backtrace.str());
		(trace ? callLog.error() : callLog.warning()) << msg.str() << callLog.endLog;
	} catch (...) {
	}
}

void DarlingServer::Call::Sigprocess::processCall() {
	int code = 0;
	int newBSDSignal = 0;

	if (auto thread = _thread.lock()) {
		// processSignal can replace the saved registers or consume the signal.
		// Record the incoming fault once, before either can happen.
		logFatalSignalForensics(
			thread, _body.bsd_signal_number, _body.linux_signal_number,
			_body.code, _body.signal_address, _body.thread_state
		);
		try {
			thread->processSignal(_body.bsd_signal_number, _body.linux_signal_number, _body.sender_pid, _body.code, _body.signal_address, _body.thread_state, _body.float_state);
			newBSDSignal = thread->pendingSignal();
		} catch (std::system_error e) {
			code = -e.code().value();
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, newBSDSignal);
};

void DarlingServer::Call::TaskIs64Bit::processCall() {
	int code = 0;
	bool is64Bit = false;

	if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.id)) {
		auto targetProcess = *maybeTargetProcess;
		is64Bit = targetProcess->is64Bit();
	} else {
		code = -ESRCH;
	}

	_sendReply(code, is64Bit);
};

void DarlingServer::Call::InterruptEnter::processCall() {
	Thread::_handleInterruptEnterForCurrentThread(_body.transparent);

	_sendReply(0);
};

void DarlingServer::Call::InterruptExit::processCall() {
	auto thread = _thread.lock();

	dtape_thread_sigexc_exit(thread->_dtapeThread);

	_sendReply(0);

	std::deque<Message> savedReplies;
	{
		std::unique_lock lock(thread->_rwlock);

		// an interrupt exit without a matching enter has nothing to restore; std::stack::top() on an empty
		// stack is undefined behaviour
		if (thread->_interrupts.empty()) {
			static std::atomic<int> interrupt_imbalance_reported{0};
			if (interrupt_imbalance_reported.fetch_add(1) < 16) {
				callLog.error() << *thread << ": interrupt exit with no matching enter; nothing to restore"
				    << callLog.endLog;
			}
			return;
		}

		savedReplies = std::move(thread->_interrupts.top().savedReplies);
		for (auto& savedReply: savedReplies) {
			thread->_recordReply("send-saved", &savedReply);
		}

		thread->_recordReply("interrupt-pop");
		thread->_interrupts.pop();
	}

	// not under `_rwlock`: a send can run a message's failure callback, which takes it
	for (auto& savedReply: savedReplies) {
		callLog.debug() << *thread << ": Going to send saved reply" << callLog.endLog;
		Server::sharedInstance().sendMessage(std::move(savedReply));
	}
};

void DarlingServer::Call::ConsoleOpen::processCall() {
	static Log consoleLog("console");

	int code = 0;
	int sockets[2] = { -1, -1 };

	// we don't really need bidirectional communication, so a pipe would suffice,
	// except that when you set O_NONBLOCK on one side of a pipe, it is set for both.

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) < 0) {
		int err = errno;
		callLog.warning() << __PRETTY_FUNCTION__ << ": socketpair failed with " << err << callLog.endLog;

		// just report EMFILE for the peer
		code = EMFILE;
	} else {
		// make our side non-blocking
		int flags = fcntl(sockets[0], F_GETFL);
		if (flags < 0) {
			code = -errno;
		} else {
			flags |= O_NONBLOCK;
			if (fcntl(sockets[0], F_SETFL, flags) < 0) {
				code = -errno;
			} else {
				// now monitor it
				auto fd = std::make_shared<FD>(sockets[0]);
				std::weak_ptr<Process> weakProcess;

				if (auto thread = _thread.lock()) {
					if (auto process = thread->process()) {
						weakProcess = process;
					}
				}

				Server::sharedInstance().addMonitor(std::make_shared<Monitor>(fd, Monitor::Event::Readable | Monitor::Event::HangUp, false, false, [fd, weakProcess](std::shared_ptr<Monitor> monitor, Monitor::Event events) {
					auto proc = weakProcess.lock();

					if (!proc || static_cast<uint64_t>(events & Monitor::Event::HangUp) != 0) {
						Server::sharedInstance().removeMonitor(monitor);
						return;
					}

					if (static_cast<uint64_t>(events & Monitor::Event::Readable) != 0) {
						std::stringstream data;
						while (true) {
							char buf[128];
							auto count = read(fd->fd(), buf, sizeof(buf) - 1);
							if (count <= 0) {
								break;
							}
							buf[count] = '\0';
							data << buf;
						}
						consoleLog.info() << *proc << ": " << data.rdbuf();
					}
				}));
			}
		}
	}

	if (code != 0) {
		if (sockets[0] >= 0) {
			close(sockets[0]);
			sockets[0] = -1;
		}
		if (sockets[1] >= 0) {
			close(sockets[1]);
			sockets[1] = -1;
		}
	}
	_sendReply(code, sockets[1]);
};

void DarlingServer::Call::SetDyldInfo::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dtape_task_set_dyld_info(process->_dtapeTask, _body.address, _body.length);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

// Answers before the main executable is started; the salt and the session stay in the server. A reply other than 0 means
// that the executable has no usable signature, for which XNU passes no string.
void DarlingServer::Call::ExecutableBoothash::processCall() {
	static const Xsim::BootSecret boot = Xsim::newBootSecret();

	struct Work {
		FD image;
		Xsim::BootHash hash{};
		bool found = false;
	};
	auto work = std::make_shared<Work>();
	work->image = FD(_body.image);
	_body.image = -1;
	const xsim_file_signature signature{
		static_cast<int64_t>(_body.slice_offset),
		static_cast<uintptr_t>(_body.signature_offset),
		static_cast<size_t>(_body.signature_size),
	};
	const unsigned pageShift = _header.architecture == dserver_rpc_architecture_arm64 ?
		XSIM_PAGE_SHIFT_ARM64 : XSIM_PAGE_SHIFT_X86_64;

	// reads the file, and the parser's buffer is larger than a microthread should put on its stack
	Thread::runBlocking([work, signature, pageShift] {
		int fd = work->image.fd();
		work->found = fd >= 0 && Xsim::executableBootHash(xsim_linux_pread_cb, &fd, signature, pageShift, boot, work->hash);
	});

	uint64_t first = 0, second = 0;
	uint32_t last = 0;
	std::memcpy(&first, work->hash.data(), sizeof(first));
	std::memcpy(&second, work->hash.data() + sizeof(first), sizeof(second));
	std::memcpy(&last, work->hash.data() + sizeof(first) + sizeof(second), sizeof(last));
	_sendReply(work->found ? 0 : -ENOEXEC, first, second, last);
};

void DarlingServer::Call::StopAfterExec::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			process->setStartSuspended(true);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::SetTracer::processCall() {
	int code = 0;
	std::shared_ptr<Process> targetProcess = nullptr;
	std::shared_ptr<Process> tracerProcess = nullptr;

	if (_body.target == 0) {
		if (auto thread = _thread.lock()) {
			targetProcess = thread->process();
		}
	} else {
		if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
			targetProcess = *maybeTargetProcess;
		}
	}

	if (targetProcess) {
		if (_body.tracer == 0) {
			// detach: the calling process stops being the tracer. Only the tracer itself may do this.
			if (_body.target == 0) {
				code = EPERM;
			} else if (auto thread = _thread.lock()) {
				if (!targetProcess->clearTracerProcess(thread->process())) {
					code = EPERM;
				}
			} else {
				code = -ESRCH;
			}
			_sendReply(code);
			return;
		} else {
			if (auto maybeTracerProcess = processRegistry().lookupEntryByNSID(_body.tracer)) {
				tracerProcess = *maybeTracerProcess;
			} else {
				// intentionally not negated because this is not an internal error;
				// this is a perfectly valid case
				code = ESRCH;
			}
		}

		if (code == 0 && tracerProcess) {
			code = _mediateAttach(targetProcess, tracerProcess);
		}

		if (code == 0) {
			if (!targetProcess->setTracerProcess(tracerProcess)) {
				// again, not negated because this isn't an internal error;
				// simply indicates there was already a tracer set for the target
				code = EPERM;
			}
		}
	} else {
		// ditto from before
		code = ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::TidForThread::processCall() {
	int code = 0;
	int32_t tid = 0;

	if (auto thread = Thread::threadForPort(_body.thread)) {
		tid = thread->nsid();
	} else {
		// might be user error (e.g. invalid port number or dead thread), so don't negate it
		code = ESRCH;
	}

	_sendReply(code, tid);
};

void DarlingServer::Call::PtraceSigexc::processCall() {
	int code = 0;

	if (auto maybeProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		auto process = *maybeProcess;

		code = _mediateTracing(process);
		if (code == 0) {
			dtape_task_set_sigexc_enabled(process->_dtapeTask, _body.enabled);
			dtape_task_try_resume(process->_dtapeTask);
		}
	} else {
		// not negated because this isn't an internal error
		code = ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::PtraceThupdate::processCall() {
	int code = 0;

	if (auto maybeThread = threadRegistry().lookupEntryByNSID(_body.target)) {
		auto thread = *maybeThread;
		auto process = thread->process();

		code = process ? _mediateTracing(process) : 0;
		if (code == 0) {
			thread->setPendingSignal(_body.signum);
		}
	} else {
		// not negated because this isn't an internal error
		code = ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::ThreadSuspended::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (!thread->waitWhileUserSuspended(_body.thread_state, _body.float_state)) {
			// a server-to-client call, for example: the thread performs it and then stays suspended
			code = -DSERVER_RPC_RESTART;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

// pid_suspend() and pid_resume(), as in XNU's bsd/vm/vm_unix.c. The codes are Darwin's and positive.
void DarlingServer::Call::PidSuspension::processCall() {
	auto thread = _thread.lock();
	auto caller = thread ? thread->process() : nullptr;
	if (!caller) {
		_sendReply(-ESRCH);
		return;
	}
	if (_body.pid == 0) {
		_sendReply(EPERM);
		return;
	}

	auto found = _body.pid > 0 ? processRegistry().lookupEntryByNSID(_body.pid) : std::nullopt;
	dtape_task_t* task = nullptr;
	if (found) {
		auto& target = *found;
		// A zombie is no longer found, also when its end has not been noticed here yet.
		bool alive;
		{
			std::shared_lock lock(target->_rwlock);
			alive = !target->_dead && target->_execWitness.checkLifetime() != ESRCH;
		}
		if (alive) {
			task = target->lookupTask(true, true);
		}
	}
	if (!task) {
		_sendReply(ESRCH);
		return;
	}

	auto image = caller->codeSigningImage();
	const int code = dtape_task_pid_suspension(task, _body.suspend, image && image->maySuspendAnyProcess);
	dtape_task_release(task);
	_sendReply(code);
};

void DarlingServer::Call::S2CPerform::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		code = thread->_s2cServeInterrupt();
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::SetExecutablePath::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::string tmpstr;
			tmpstr.resize(_body.buffer_size);
			if (!process->readMemory((uintptr_t)_body.buffer, tmpstr.data(), _body.buffer_size, &code)) {
				code = -code;
			} else {
				process->setExecutablePath(tmpstr.c_str());
				if (Xsim::frameTraceEnabled()) {
					callLog.error() << "XSIM_EXECUTABLE_PATH pid=" << process->id() << "(" << process->nsid()
						<< ") birth=" << process->_watchBirthSequence << " path=" << tmpstr.c_str() << callLog.endLog;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
}

namespace {

	// The last known path of each file that has been given a file reference. References are shared
	// between processes, so this can't live in any one of them. The server only remembers these paths:
	// it never accesses them, and the process asking for a path checks that it still leads to the file.
	class FileRefPaths {
	public:
		void remember(uint64_t device, uint64_t inode, std::string path) {
			std::unique_lock lock(_mutex);
			const Key key(device, inode);
			auto found = _entries.find(key);

			if (found != _entries.end()) {
				_order.erase(found->second);
				_entries.erase(found);
			}

			_order.emplace_front(key, std::move(path));
			_entries.emplace(key, _order.begin());

			if (_entries.size() > maximumEntries) {
				_entries.erase(_order.back().first);
				_order.pop_back();
			}
		};

		bool lookup(uint64_t device, uint64_t inode, std::string& path) {
			std::unique_lock lock(_mutex);
			auto found = _entries.find(Key(device, inode));

			if (found == _entries.end()) {
				return false;
			}

			_order.splice(_order.begin(), _order, found->second);
			path = found->second->second;
			return true;
		};

	private:
		using Key = std::pair<uint64_t, uint64_t>;
		using Entry = std::pair<Key, std::string>;

		static constexpr size_t maximumEntries = 65536;

		std::mutex _mutex;
		std::list<Entry> _order; // most recently used first
		std::map<Key, std::list<Entry>::iterator> _entries;
	};

	FileRefPaths fileRefPaths;

};

void DarlingServer::Call::FileRefRegister::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.path_length == 0) {
				code = -EINVAL;
			} else if (_body.path_length >= PATH_MAX) {
				code = -ENAMETOOLONG;
			} else {
				std::string path;
				path.resize(_body.path_length);

				if (!process->readMemory((uintptr_t)_body.path, path.data(), _body.path_length, &code)) {
					code = -code;
				} else {
					fileRefPaths.remember(_body.device, _body.inode, std::move(path));
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::FileRefPath::processCall() {
	int code = 0;
	uint64_t fullLength = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::string path;

			if (!fileRefPaths.lookup(_body.device, _body.inode, path)) {
				code = -ENOENT;
			} else {
				fullLength = path.length();

				if (path.length() >= _body.buffer_size) {
					code = -ENAMETOOLONG;
				} else if (!process->writeMemory((uintptr_t)_body.buffer, path.c_str(), path.length() + 1, &code)) {
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, fullLength);
};

void DarlingServer::Call::SetExecutableUuid::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::array<uint8_t, 16> uuid;
			if (!process->readMemory((uintptr_t)_body.uuid, uuid.data(), uuid.size(), &code)) {
				// readMemory returns a positive error code, but we want a negative one
				code = -code;
			} else {
				process->setExecutableUuid(uuid);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::GetExecutableUuid::processCall() {
	int code = 0;

	if (auto callingThread = _thread.lock()) {
		if (auto callingProcess = callingThread->process()) {
			if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.pid)) {
				auto uuid = (*maybeTargetProcess)->executableUuid();
				if (!callingProcess->writeMemory((uintptr_t)_body.uuid, uuid.data(), uuid.size(), &code)) {
					code = -code;
				}
			} else {
				// not negated because this is an acceptable case (see GetExecutablePath).
				code = ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::SetProcessResponsibility::processCall() {
	auto thread = _thread.lock();
	auto caller = thread ? thread->process() : nullptr;
	if (!caller) {
		_sendReply(-ESRCH);
		return;
	}
	if (_body.pid <= 0 || _body.responsible_pid <= 0) {
		_sendReply(-EINVAL);
		return;
	}
	// The authenticated caller supplies its own identity as the responsible process.
	if (_body.responsible_pid != caller->nsid() || !caller->maySetProcessResponsibility()) {
		_sendReply(-EPERM);
		return;
	}
	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (!target || (*target)->isDead()) {
		_sendReply(-ESRCH);
		return;
	}
	_sendReply((*target)->setResponsibleProcess(caller) ? 0 : -EPERM);
};

void DarlingServer::Call::GetProcessResponsibility::processCall() {
	auto thread = _thread.lock();
	if (!thread || !thread->process()) {
		_sendReply(-ESRCH, 0);
		return;
	}
	if (_body.pid <= 0) {
		_sendReply(-EINVAL, 0);
		return;
	}
	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (!target || (*target)->isDead()) {
		_sendReply(-ESRCH, 0);
		return;
	}
	_sendReply(0, (*target)->responsibleProcessID());
};

void DarlingServer::Call::SetExecutablePlatform::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH);
		return;
	}

	process->setExecutablePlatform(_body.platform);
	_sendReply(0);
};

void DarlingServer::Call::GetExecutablePlatform::processCall() {
	auto thread = _thread.lock();
	auto caller = thread ? thread->process() : nullptr;
	if (!caller) {
		_sendReply(-ESRCH);
		return;
	}

	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (!target) {
		_sendReply(-ESRCH);
		return;
	}

	uint32_t platform = (*target)->executablePlatform();
	int error;
	if (!caller->writeMemory((uintptr_t)_body.platform, &platform, sizeof(platform), &error)) {
		_sendReply(-error);
		return;
	}
	_sendReply(0);
};

void DarlingServer::Call::GetProcessUniqueIdentifiers::processCall() {
	auto thread = _thread.lock();
	auto caller = thread ? thread->process() : nullptr;
	if (!caller) {
		_sendReply(-ESRCH, 0, 0, 0);
		return;
	}

	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (!target) {
		_sendReply(-ESRCH, 0, 0, 0);
		return;
	}

	auto& process = **target;
	std::shared_lock lock(process._rwlock);
	if (!process._dtapeTask) {
		lock.unlock();
		_sendReply(-ESRCH, 0, 0, 0);
		return;
	}
	uint64_t uniqueId, parentUniqueId;
	int32_t pidVersion;
	dtape_task_get_proc_identifiers(process._dtapeTask, &uniqueId, &parentUniqueId, &pidVersion);
	auto uuid = process._executableUuid;
	lock.unlock();

	int error;
	if (!caller->writeMemory((uintptr_t)_body.uuid, uuid.data(), uuid.size(), &error)) {
		_sendReply(-error, 0, 0, 0);
		return;
	}
	_sendReply(0, uniqueId, parentUniqueId, pidVersion);
}

void DarlingServer::Call::GetExecutablePath::processCall() {
	int code = 0;
	uint64_t fullLength;

	if (auto callingThread = _thread.lock()) {
		if (auto callingProcess = callingThread->process()) {
			if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.pid)) {
				auto targetProcess = *maybeTargetProcess;
				auto path = targetProcess->currentExecutablePath();
				auto len = std::min(path.length() + 1, _body.buffer_size);
				if (!callingProcess->writeMemory((uintptr_t)_body.buffer, path.c_str(), len, &code)) {
					code = -code;
				}
				fullLength = path.length();
			} else {
				// not negated because this is an acceptable case.
				// e.g. the target process may have died before the call was processed.
				code = ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, fullLength);
}

void DarlingServer::Call::Groups::processCall() {
	int code = 0;
	uint32_t count = 0;

	// The legacy pair cannot clear a list. It uses the same privileged
	// authority as the typed calls; an unknown list stays unsupported.
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.new_groups != 0 && _body.new_group_count > 0) {
				uint32_t newGroups[XSIM_NGROUPS] = {0};
				if (_body.new_group_count > XSIM_NGROUPS) {
					code = -EINVAL;
				} else if (!process->readMemory((uintptr_t)_body.new_groups, newGroups, _body.new_group_count * sizeof(uint32_t), &code)) {
					code = -code;
				} else {
					code = xsim_thread_credential_setgroups(process->_dtapeTask, thread->_dtapeThread,
						_body.new_group_count, newGroups, XSIM_KAUTH_UID_NONE, XSIM_GROUPS_SETGROUPS);
				}
			}

			uint32_t current[XSIM_NGROUPS] = {0};
			if (code == 0) code = xsim_thread_credential_groups(process->_dtapeTask, thread->_dtapeThread, current, &count);
			if (code == 0 && _body.old_groups != 0 && _body.old_group_space > 0) {
				auto len = std::min<uint64_t>(count, _body.old_group_space) * sizeof(uint32_t);
				if (!process->writeMemory((uintptr_t)_body.old_groups, current, len, &code)) {
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, count);
};

void DarlingServer::Call::DebugListProcesses::processCall() {
	int code = 0;
	auto processes = processRegistry().copyEntries();
	int pipes[2] = {-1, -1};

	code = pipe(pipes);
	if (code == 0) {
		for (const auto& process: processes) {
			dserver_debug_process_t debugProcess;
			debugProcess.pid = process->nsid();
			debugProcess.port_count = dtape_debug_task_port_count(process->_dtapeTask);
			write(pipes[1], &debugProcess, sizeof(debugProcess));
		}

		close(pipes[1]);
	}

	_sendReply(code, processes.size(), pipes[0]);
};

void DarlingServer::Call::DebugListPorts::processCall() {
	int code = 0;
	uint64_t portCount = 0;
	int pipes[2] = {-1, -1};

	if (auto maybeProcess = processRegistry().lookupEntryByNSID(_body.process)) {
		auto process = *maybeProcess;

		code = pipe(pipes);
		if (code == 0) {
			portCount = dtape_debug_task_list_ports(process->_dtapeTask, [](void* context, const dtape_debug_port_t* port) {
				int& writeFD = *(int*)context;
				dserver_debug_port_t debugPort;

				debugPort.port_name = port->name;
				debugPort.rights = port->rights;
				debugPort.refs = port->refs;
				debugPort.messages = port->messages;

				write(writeFD, &debugPort, sizeof(debugPort));

				return true;
			}, &pipes[1]);
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, portCount, pipes[0]);
};

void DarlingServer::Call::DebugListMembers::processCall() {
	int code = 0;
	uint64_t portCount = 0;
	int pipes[2] = {-1, -1};

	if (auto maybeProcess = processRegistry().lookupEntryByNSID(_body.process)) {
		auto process = *maybeProcess;

		code = pipe(pipes);
		if (code == 0) {
			portCount = dtape_debug_portset_list_members(process->_dtapeTask, _body.portset, [](void* context, const dtape_debug_port_t* port) {
				int& writeFD = *(int*)context;
				dserver_debug_port_t debugPort;

				debugPort.port_name = port->name;
				debugPort.rights = port->rights;
				debugPort.refs = port->refs;
				debugPort.messages = port->messages;

				write(writeFD, &debugPort, sizeof(debugPort));

				return true;
			}, &pipes[1]);
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, portCount, pipes[0]);
};

void DarlingServer::Call::DebugListMessages::processCall() {
	int code = 0;
	uint64_t portCount = 0;
	int pipes[2] = {-1, -1};

	if (auto maybeProcess = processRegistry().lookupEntryByNSID(_body.process)) {
		auto process = *maybeProcess;

		code = pipe(pipes);
		if (code == 0) {
			portCount = dtape_debug_port_list_messages(process->_dtapeTask, _body.port, [](void* context, const dtape_debug_message_t* port) {
				int& writeFD = *(int*)context;
				dserver_debug_message_t debugMessage;

				debugMessage.sender = port->sender;
				debugMessage.size = port->size;

				write(writeFD, &debugMessage, sizeof(debugMessage));

				return true;
			}, &pipes[1]);
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, portCount, pipes[0]);
};

DSERVER_CLASS_SOURCE_DEFS;

// Narrow ordinary-spawn contract. The token identifies a transaction; it is
// never authority by itself. Call::create verifies SCM_CREDENTIALS against
// Process::id(), and this call also excludes a forged cross-process tid.
void DarlingServer::Call::Watchports::processCall() {
 int code = -3;
 uint64_t value = 0;
 auto thread = _thread.lock();
 auto process = thread ? thread->process() : nullptr;
 if (!process || process->nsid() != _header.pid) {
  _sendReply(-1, 0); return;
 }
 if (_body.operation == 1) {
  uint32_t names[128];
  if (!_body.count || _body.count > 128) { _sendReply(-22, 0); return; }
  dtape_task_t* generation = nullptr;
  {
   std::shared_lock lock(process->_rwlock);
   if (!process->_dead && !process->_pendingReplacement && process->_dtapeTask) {
    generation = process->_dtapeTask;
    dtape_task_retain(generation);
   }
  }
  if (!generation) { _sendReply(-3, 0); return; }
  // readMemory takes _rwlock internally. Recheck the retained task generation
  // after this unlocked user-memory access, before interpreting any name.
  bool copied = process->readMemory(_body.names, names, _body.count * sizeof(uint32_t));
  {
   std::unique_lock lock(process->_rwlock);
   if (!copied) code = -14;
   else if (process->_dead || process->_pendingReplacement || process->_dtapeTask != generation) code = -3;
   else {
    static std::atomic<uint64_t> nextToken{0};
    Process::WatchTransaction transaction;
    code = dtape_watchports_prepare(generation, names, _body.count, &transaction.ports);
    if (!code) {
     value = ++nextToken;
     transaction.parentTask = generation;
     dtape_task_retain(generation);
     transaction.bornAfter = Process::_watchBirthCounter.load();
     if (!value) { process->_releaseWatchTransaction(transaction); code = -12; }
     else try {
      if (!process->_watchTransactions.emplace(value, transaction).second) {
       process->_releaseWatchTransaction(transaction); code = -12;
      }
     } catch (const std::bad_alloc&) {
      process->_releaseWatchTransaction(transaction); code = -12;
     }
    }
   }
  }
  dtape_task_release(generation);
 } else if (_body.operation == 2) {
  auto found = processRegistry().lookupEntryByNSID(_body.child_pid);
  auto child = found ? *found : nullptr;
  if (!child || child == process || child->parentProcess() != process) {
   _sendReply(-1, 0); return;
  }
  std::unique_lock parentLock(process->_rwlock);
  std::shared_lock childLock(child->_rwlock);
  auto it = process->_watchTransactions.find(_body.token);
  if (it == process->_watchTransactions.end()) code = -22;
  else if (process->_dead || process->_pendingReplacement || child->_dead || !child->_dtapeTask ||
           child->_watchBirthSequence <= it->second.bornAfter ||
           child->_pendingSpawnWatches || dtape_watchports_has(child->_dtapeTask) ||
           it->second.parentTask != process->_dtapeTask ||
           it->second.childTask || child->_pendingReplacement) code = -1;
  else {
   it->second.child = child;
   it->second.childTask = child->_dtapeTask;
   dtape_task_retain(it->second.childTask);
   code = 0;
  }
 } else if (_body.operation == 3) {
  auto parent = process->parentProcess();
  if (!parent || thread->nsid() != process->nsid()) { _sendReply(-1, 0); return; }
  std::unique_lock parentLock(parent->_rwlock);
  std::unique_lock childLock(process->_rwlock);
  auto it = parent->_watchTransactions.find(_body.token);
  if (it == parent->_watchTransactions.end()) code = -22;
  else if (!it->second.childTask) code = -35; // bind has not arrived; do not consume
  else if (parent->_dead || parent->_pendingReplacement || process->_dead ||
           !process->_dtapeTask || dtape_watchports_has(process->_dtapeTask) ||
           it->second.parentTask != parent->_dtapeTask ||
           it->second.child.lock() != process ||
           it->second.childTask != process->_dtapeTask ||
           process->_pendingReplacement) code = -1;
  else {
   if (process->_pendingSpawnWatches) code = -22;
   else {
    // All allocations and authentication finish before the exec error pipe
    // closes. Port linkage changes only at successful exec check-in.
    process->_pendingSpawnWatches = it->second.ports;
    it->second.ports = nullptr;
    code = 0;
   }
   parent->_releaseWatchTransaction(it->second);
   parent->_watchTransactions.erase(it);
  }
 } else if (_body.operation == 4) {
  std::unique_lock lock(process->_rwlock);
  auto it = process->_watchTransactions.find(_body.token);
  if (it == process->_watchTransactions.end()) code = -22;
  else if (it->second.parentTask != process->_dtapeTask) code = -1;
  else {
   process->_releaseWatchTransaction(it->second);
   process->_watchTransactions.erase(it);
   code = 0;
  }
 } else if (_body.operation == 5) {
  std::shared_lock lock(process->_rwlock);
  if (!process->_dead && process->_dtapeTask) {
   value = (uint64_t(process->_watchTransactions.size()) << 32) |
           dtape_watchports_count(process->_dtapeTask);
   code = 0;
  }
 } else if (_body.operation == 11 || _body.operation == 12) {
  std::unique_lock lock(process->_rwlock);
  if (!process->_dead && !process->_pendingReplacement && process->_dtapeTask)
   code = dtape_task_dataless_policy(process->_dtapeTask, thread->_dtapeThread,
       _body.operation - 10, _body.count, _body.child_pid, &value);
 } else if (_body.operation >= 6 && _body.operation <= 10) {
  // Existing RPC authentication limits metadata to the calling process.
  std::unique_lock lock(process->_rwlock);
  auto task = process->_dtapeTask;
  if (!process->_dead && !process->_pendingReplacement && task) {
   code = dtape_task_ui_spawn_metadata(task, _body.operation, _body.token,
       _body.count, _body.child_pid, &value);
  }
 } else code = -22;
 _sendReply(code, value);
}

static DarlingServer::Log codeSigningLog("codesign");

// where the trust store is in the prefix when `TrustStorePath` is not set
static constexpr const char* defaultTrustStorePath = "/private/var/db/darling/trustcache";

// the key that signs the trust store, in the Darling installation (outside the prefix's writable layer)
static std::string trustStorePublicKeyPath() {
	return DarlingServer::Config::libexecPath() + "/private/var/db/darling/trustcache.pub";
}

static bool trustStoreContains(const uint8_t* cdhash) {
	auto config = DarlingServer::SystemConfig::sharedInstance().current();
	std::string path = defaultTrustStorePath;
	std::string error;

	if (config.trust_store_path[0] != '\0') {
		path.assign(config.trust_store_path, strnlen(config.trust_store_path, sizeof(config.trust_store_path)));
	}

	bool found = DarlingServer::TrustStore::sharedInstance().contains(DarlingServer::Server::sharedInstance().prefix(), path, trustStorePublicKeyPath(), cdhash, error);

	if (!error.empty()) {
		codeSigningLog.warning() << "Cannot use the trust store " << path << ": " << error << codeSigningLog.endLog;
	}

	return found;
};

// looks up the process `pid` (0 for the caller); anyone may read the state of any process,
// only root may change that of another process
static int lookUpCodeSigningTarget(const std::shared_ptr<DarlingServer::Process>& caller, int32_t pid, bool modify, std::shared_ptr<DarlingServer::Process>& target) {
	if (pid == 0 || pid == caller->nsid()) {
		target = caller;
		return 0;
	}

	auto maybeTarget = DarlingServer::processRegistry().lookupEntryByNSID(pid);
	if (!maybeTarget) {
		return -ESRCH;
	}
	target = *maybeTarget;

	return (!modify || caller->guestUID() == 0) ? 0 : -EPERM;
};

int DarlingServer::Call::_mediateAttach(std::shared_ptr<Process> target, std::shared_ptr<Process> tracer) {
	using namespace CodeSigning;

	auto state = target->codeSigningState();
	if (state.code_signing_policy == dserver_code_signing_policy_off) {
		return 0;
	}

	bool isSelf = (tracer == target);
	std::shared_ptr<Process> caller;
	if (auto thread = _thread.lock()) {
		caller = thread->process();
	}

	// only the tracer itself (attaching) or the target (asking to be traced) may set a tracer
	bool fromParty = caller && (caller == tracer || caller == target);

	auto csr = SystemConfig::sharedInstance().current().csr_active_config;
	bool allowed = fromParty && attachRule(isSelf, tracer->guestUID(), target->guestUID(), state, csr);
	auto verdict = applyPolicy(state.code_signing_policy, allowed);

	if (verdict == Verdict::Denied) {
		codeSigningLog.warning() << "Attaching " << *tracer << " to " << *target << " denied" << codeSigningLog.endLog;
		// not negated, like the other errors of this call; ptrace() reports EBUSY for a process that denied attachment
		return (state.darling_flags & DSERVER_CS_DENY_ATTACH) ? EBUSY : EPERM;
	} else if (verdict == Verdict::WouldDeny) {
		codeSigningLog.info() << "Attaching " << *tracer << " to " << *target << " would be denied under enforcement" << codeSigningLog.endLog;
	}

	return 0;
};

int DarlingServer::Call::_mediateTracing(std::shared_ptr<Process> target) {
	using namespace CodeSigning;

	auto state = target->codeSigningState();
	if (state.code_signing_policy == dserver_code_signing_policy_off) {
		return 0;
	}

	std::shared_ptr<Process> caller;
	if (auto thread = _thread.lock()) {
		caller = thread->process();
	}

	// only the process's tracer, or the process itself, may change how it is traced
	bool allowed = caller && (caller == target || caller == target->tracerProcess());
	auto verdict = applyPolicy(state.code_signing_policy, allowed);

	if (verdict == Verdict::Denied) {
		codeSigningLog.warning() << "Tracing request for " << *target << " from a process that is not its tracer denied" << codeSigningLog.endLog;
		// not negated, like the other errors of these calls
		return EPERM;
	} else if (verdict == Verdict::WouldDeny) {
		codeSigningLog.info() << "Tracing request for " << *target << " from a process that is not its tracer would be denied under enforcement" << codeSigningLog.endLog;
	}

	return 0;
};

void DarlingServer::Call::CsRegisterImage::processCall() {
	int code = 0;
	uint32_t flags = 0;

	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH, 0);
		return;
	}
	if (!process->imageLaunchRequirement().second.empty()) {
		// An older loader cannot enforce a requirement. Stop it before it can enter the image.
		thread->sendSignal(SIGKILL);
		_sendReply(-EPERM, 0);
		return;
	}

	// read before anything is recorded; the descriptor stays ours (and is closed with the call).
	// pages and the CMS signature are only checked when the process's policy asks for it.
	auto policy = process->codeSigningState().code_signing_policy;
	// The image can be on a file system that a guest process serves (such as a mounted disk image), and that
	// process may need this server before it can answer, so the image is read beside the call loop. The call
	// (with the descriptor) is kept alive in case the guest thread goes away meanwhile.
	auto call = std::static_pointer_cast<CsRegisterImage>(thread->activeCall());
	process.reset();
	thread.reset();
	auto image = std::make_shared<CodeSigning::Image>();
	Thread::runBlocking([call = std::move(call), image, policy] {
		*image = CodeSigning::verifyImage(call->_body.image, call->_body.image_offset, CodeSigning::checksForPolicy(policy), trustStoreContains);
	});

	thread = _thread.lock();
	process = thread ? thread->process() : nullptr;
	if (!process) {
		code = -ESRCH;
	} else if (!process->registerCodeSigningImage(image)) {
		code = -EPERM;
	} else {
		flags = image->state.flags;
		if (image->state.status == dserver_cs_status_invalid && !image->error.empty()) {
			codeSigningLog.info() << *process << ": the image's signature is not valid: " << image->error << codeSigningLog.endLog;
		} else if (policy == dserver_code_signing_policy_warn && !image->error.empty()) {
			codeSigningLog.warning() << *process << ": the image's signature would not be valid under enforcement: " << image->error << codeSigningLog.endLog;
		}
	}

	_sendReply(code, flags);
};

void DarlingServer::Call::CsHasLaunchRequirement::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	_sendReply(process ? 0 : -ESRCH, process && !process->imageLaunchRequirement().second.empty());
}

void DarlingServer::Call::CsRegisterLaunchImage::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH, 0);
		return;
	}
	auto [generation, bytes] = process->imageLaunchRequirement();
	if (bytes.empty()) {
		_sendReply(-EINVAL, 0);
		return;
	}

	// read beside the call loop, as in CsRegisterImage
	auto call = std::static_pointer_cast<CsRegisterLaunchImage>(thread->activeCall());
	process.reset();
	thread.reset();
	auto image = std::make_shared<CodeSigning::Image>();
	auto result = std::make_shared<int>(-EIO);
	Thread::runBlocking([call = std::move(call), image, result, requirement = std::move(bytes)] {
		*result = CodeSigning::verifyLaunchImage(call->_body.image, call->_body.image_offset,
			{requirement.data(), requirement.size()}, trustStoreContains, *image);
	});

	thread = _thread.lock();
	process = thread ? thread->process() : nullptr;
	int code = process ? *result : -ESRCH;
	if (code == 0 && !process->registerCodeSigningImage(image, generation)) {
		code = -EPERM;
	}
	_sendReply(code, code == 0 ? image->state.flags : 0);
}

void DarlingServer::Call::CsGetState::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<Process> target;

			if (_body.state_size != sizeof(dserver_cs_state_t)) {
				code = -EINVAL;
			} else if ((code = lookUpCodeSigningTarget(process, _body.pid, false, target)) == 0) {
				auto state = target->codeSigningState();
				if (!process->writeMemory(_body.state, &state, sizeof(state), &code)) {
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

// XNU's executable boothash binds the selected CodeDirectory to a boot session.
static int executableHashes(const dserver_cs_state_t& state, dserver_executable_hashes_t& hashes) {
	// Permissive signature reporting can mark an image valid before it has a CodeDirectory.
	if (state.status != dserver_cs_status_valid || state.hash_type == 0) {
		return -ENOENT;
	}

	// A darlingserver instance serves one boot of the prefix. Keep a random key
	// for its lifetime so that the same executable sees a stable value across execs.
	using BootKey = std::array<unsigned char, 32>;
	static const auto bootKey = []() -> std::optional<BootKey> {
		BootKey key;
		if (RAND_bytes(key.data(), key.size()) != 1) {
			return std::nullopt;
		}
		return key;
	}();

	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int digestSize = 0;
	if (!bootKey || !HMAC(EVP_sha256(), bootKey->data(), bootKey->size(), state.cdhash, sizeof(state.cdhash),
	          digest, &digestSize) || digestSize < sizeof(hashes.boothash)) {
		return -EIO;
	}

	memcpy(hashes.cdhash, state.cdhash, sizeof(hashes.cdhash));
	memcpy(hashes.boothash, digest, sizeof(hashes.boothash));
	return 0;
};

void DarlingServer::Call::CsGetExecutableHashes::processCall() {
	int code = -ESRCH;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dserver_executable_hashes_t hashes;
			code = executableHashes(process->codeSigningState(), hashes);
			if (code == 0 && !process->writeMemory(_body.hashes, &hashes, sizeof(hashes), &code)) {
				code = -code;
			}
		}
	}

	_sendReply(code);
};

static int copyCodeSigningEntitlements(const std::shared_ptr<DarlingServer::Process>& caller,
		const std::shared_ptr<const DarlingServer::CodeSigning::Image>& image,
		bool der, uintptr_t buffer, uint64_t size, uint64_t& length) {
	if (!image) {
		return 0;
	}

	const auto& blob = der ? image->derEntitlements : image->entitlements;
	length = blob.size();
	if (length > size) {
		return -ERANGE;
	}
	int code = 0;
	if (length > 0 && !caller->writeMemory(buffer, blob.data(), blob.size(), &code)) {
		return -code;
	}
	return 0;
};

void DarlingServer::Call::CsCopyEntitlements::processCall() {
	int code = 0;
	uint64_t length = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<Process> target;

			if ((code = lookUpCodeSigningTarget(process, _body.pid, false, target)) == 0) {
				code = copyCodeSigningEntitlements(process, target->codeSigningImage(), _body.der,
					_body.buffer, _body.buffer_size, length);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, length);
};

void DarlingServer::Call::CsCopyEntitlementsByAudit::processCall() {
	int code = -ESRCH;
	uint64_t length = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<Process> target;
			code = lookUpCodeSigningTarget(process, _body.pid, false, target);
			if (code == 0) {
				std::shared_ptr<const CodeSigning::Image> image;
				if (target->codeSigningImageForAuditVersion(_body.pidversion, image)) {
					code = copyCodeSigningEntitlements(process, image, _body.der,
						_body.buffer, _body.buffer_size, length);
				} else {
					code = -ESRCH;
				}
			}
		}
	}

	_sendReply(code, length);
};

void DarlingServer::Call::CsUpdateFlags::processCall() {
	int code = 0;
	uint32_t flags = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<Process> target;

			if ((_body.set_flags & ~CodeSigning::settableFlags()) != 0 || (_body.clear_flags & ~CodeSigning::clearableFlags()) != 0) {
				code = -EINVAL;
			} else if ((code = lookUpCodeSigningTarget(process, _body.pid, true, target)) == 0) {
				if ((_body.clear_flags & CodeSigning::libraryValidationFlags()) != 0) {
					// a process can only turn its own library validation off
					auto image = target->codeSigningImage();
					if (target != process || !CodeSigning::clearLibraryValidationRule(target->codeSigningState().code_signing_policy, image ? *image : CodeSigning::Image())) {
						code = -EPERM;
					}
				}
				if (code == 0) {
					flags = target->updateCodeSigningFlags(_body.set_flags, _body.clear_flags);
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, flags);
};

void DarlingServer::Call::CsDenyAttach::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			process->denyAttach();
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::CsMarkSandboxed::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			process->markSandboxed();
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::CsVerifyImage::processCall() {
	int code = 0;
	uint32_t status = dserver_cs_status_invalid;
	uint32_t flags = 0;
	uint64_t codeLimit = 0;
	uint32_t pageSizeLog2 = 0;
	bool libraryValidationOk = false;

	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH, status, flags, codeLimit, pageSizeLog2, libraryValidationOk);
		return;
	}
	auto policy = process->codeSigningState().code_signing_policy;
	// read beside the call loop, as in CsRegisterImage
	auto call = std::static_pointer_cast<CsVerifyImage>(thread->activeCall());
	process.reset();
	thread.reset();
	auto library = std::make_shared<CodeSigning::Image>();
	auto inSharedCache = std::make_shared<bool>(false);
	Thread::runBlocking([call = std::move(call), library, inSharedCache, policy] {
		auto sharedCache = CodeSigning::verifySharedCache(call->_body.image, call->_body.image_offset);
		*inSharedCache = sharedCache.has_value();
		*library = sharedCache ? std::move(*sharedCache) :
			CodeSigning::verifyImage(call->_body.image, call->_body.image_offset, CodeSigning::checksForPolicy(policy), trustStoreContains);
	});

	thread = _thread.lock();
	process = thread ? thread->process() : nullptr;
	if (process) {
		auto state = process->codeSigningState();
		bool enforced = state.code_signing_policy == dserver_code_signing_policy_enforce;
		auto mainImage = process->codeSigningImage();
		std::string error;

		status = library->state.status;
		flags = library->state.flags;
		codeLimit = library->state.code_limit;
		pageSizeLog2 = library->pageSizeLog2;
		// library validation only refuses anything under enforcement
		libraryValidationOk = !enforced || (!*inSharedCache &&
			CodeSigning::libraryValidationAllows(state, mainImage ? *mainImage : CodeSigning::Image(), *library, error));
	} else {
		code = -ESRCH;
	}

	_sendReply(code, status, flags, codeLimit, pageSizeLog2, libraryValidationOk);
};

void DarlingServer::Call::CsVerifySimulatorLoader::processCall() {
	uint64_t signedEnd = 0;
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH, signedEnd);
		return;
	}

	// read beside the call loop, as in CsRegisterImage
	auto call = std::static_pointer_cast<CsVerifySimulatorLoader>(thread->activeCall());
	process.reset();
	thread.reset();
	auto result = std::make_shared<std::pair<int, uint64_t>>(-EIO, 0);
	Thread::runBlocking([call = std::move(call), result] {
		result->first = CodeSigning::verifySimulatorLoader(call->_body.image, call->_body.image_offset,
			call->_body.signature_offset, call->_body.signature_size, result->second);
	});
	_sendReply(result->first, result->second);
}

void DarlingServer::Call::CsVerifyDyldCache::processCall() {
	auto thread = _thread.lock();
	if (!thread || !thread->process()) {
		_sendReply(-ESRCH);
		return;
	}

	// Keep the request and its file descriptor alive if the guest thread
	// exits while the blocking worker is still reading the cache.
	auto call = std::static_pointer_cast<CsVerifyDyldCache>(thread->activeCall());
	thread.reset();
	auto result = std::make_shared<int>(-EIO);
	Thread::runBlocking([call = std::move(call), result] {
		*result = CodeSigning::verifyDyldCache(call->_body.file, call->_body.signature_offset, call->_body.signature_size);
	});
	_sendReply(*result);
}

//
// IOSurface service (see "IOSurface service" in rpc-supplement.h)
//

void DarlingServer::Call::IosurfaceRetain::processCall() {
	int code = 0;
	uint32_t surfaceID = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().retain(process->id(), _body.memory, _body.id_hint, _body.flags, _body.counter_offset, &surfaceID);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, surfaceID);
};

void DarlingServer::Call::IosurfaceRelease::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().release(process->id(), _body.surface_id);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::IosurfaceLookup::processCall() {
	int code = 0;
	int memory = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().lookup(process->id(), _body.surface_id, &memory);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	// the reply takes ownership of the new descriptor
	_sendReply(code, memory);
};

void DarlingServer::Call::IosurfacePublishGpuBuffer::processCall() {
	int code = 0;
	int published = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dserver_iosurface_gpu_buffer_t info;
			if (_body.info_size != sizeof(info)) {
				code = -EINVAL;
			} else if (!process->readMemory(_body.info, &info, sizeof(info), &code)) {
				code = -code;
			} else {
				dserver_iosurface_gpu_buffer_t publishedInfo;
				code = IOSurfaceRegistry::sharedInstance().publishGPUBuffer(process->id(), _body.surface_id, _body.buffer, info, &published, &publishedInfo);
				if (code == 0 && !process->writeMemory(_body.info, &publishedInfo, sizeof(publishedInfo), &code)) {
					code = -code;
					close(published);
					published = -1;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, published);
};

void DarlingServer::Call::IosurfaceCopyGpuBuffer::processCall() {
	int code = 0;
	int buffer = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dserver_iosurface_gpu_buffer_t info;
			if (_body.info_size != sizeof(info)) {
				code = -EINVAL;
			} else {
				code = IOSurfaceRegistry::sharedInstance().copyGPUBuffer(process->id(), _body.surface_id, &buffer, &info);
				if (code == 0 && !process->writeMemory(_body.info, &info, sizeof(info), &code)) {
					code = -code;
					close(buffer);
					buffer = -1;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, buffer);
};

void DarlingServer::Call::IosurfaceSetUsage::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().setUsage(process->id(), _body.surface_id, _body.usage);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::IosurfaceGetState::processCall() {
	int code = 0;
	IOSurfaceRegistry::State state {};

	if (auto thread = _thread.lock()) {
		if (thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().getState(_body.surface_id, &state);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, state.holders, state.memoryUsers, state.flags);
};

void DarlingServer::Call::IosurfaceCreatePort::processCall() {
	uint32_t portName = 0;
	int code = -ESRCH;
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			int exported = -1;
			code = IOSurfaceRegistry::sharedInstance().exportPort(process->id(), _body.surface_id, _body.memory, &exported);
			if (code == 0) {
				// The use is given back exactly once, also on failure; the descriptor only becomes the fileport's on success.
				auto release = [](void* context) {
					IOSurfaceRegistry::sharedInstance().releasePort(static_cast<uint32_t>(reinterpret_cast<uintptr_t>(context)));
				};
				code = dtape_fileport_makeport_with_release(process->_dtapeTask, &exported, &portName,
					release, reinterpret_cast<void*>(static_cast<uintptr_t>(_body.surface_id)));
				if (exported >= 0) {
					close(exported);
				}
			}
		}
	}

	_sendReply(code, portName);
};

void DarlingServer::Call::IosurfacePortUseCount::processCall() {
	uint32_t count = 0;
	int code = -ESRCH;
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().portUseCount(process->id(), _body.surface_id, &count);
		}
	}
	_sendReply(code, count);
};

void DarlingServer::Call::KernelControlOpen::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	FD client;
	int status = -ESRCH;
	if (process) {
		try {
			status = KernelControl::openSocket(client);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, client.extract());
}

void DarlingServer::Call::KernelControlChannelId::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	KernelControl::ChannelID id = {};
	uint64_t first = 0;
	uint64_t second = 0;
	int status = process ? KernelControl::getChannelID(_body.socket, id) : -ESRCH;
	if (status == 0) {
		memcpy(&first, id.data(), sizeof first);
		memcpy(&second, id.data() + sizeof first, sizeof second);
	}
	_sendReply(status, first, second);
}

void DarlingServer::Call::KernelControlAttachUtun::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	uint32_t unit = 0;
	int status = -ESRCH;
	if (process) {
		FD tunnel(_body.tunnel);
		_body.tunnel = -1;
		try {
			status = KernelControl::attachUtun(_body.socket, std::move(tunnel), unit);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, unit);
}

void DarlingServer::Call::KernelControlQuery::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	uint32_t unit = 0;
	int status = process ? KernelControl::querySocket(_body.socket, unit) : -ESRCH;
	_sendReply(status, unit);
}

void DarlingServer::Call::KernelControlSetChannel::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	int status = -ESRCH;
	if (process) {
		try {
			status = _body.enabled
				? KernelControl::enableChannel(_body.socket, process->procDirectory(), process->eternalID())
				: KernelControl::disableChannel(_body.socket);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		} catch (const std::system_error& error) {
			status = -error.code().value();
		}
	}
	_sendReply(status);
}

void DarlingServer::Call::SkywalkOpenChannel::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	KernelControl::ChannelID id;
	memcpy(id.data(), &_body.id_first, sizeof _body.id_first);
	memcpy(id.data() + sizeof _body.id_first, &_body.id_second, sizeof _body.id_second);
	FD channel;
	int status = -ESRCH;
	if (process) {
		// The UTUN kernel pipe has a single client port.
		if (_body.port != 0) {
			_sendReply(-EINVAL, -1);
			return;
		}
		try {
			status = KernelControl::openChannel(id, process->eternalID(), channel);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		} catch (const std::system_error& error) {
			status = -error.code().value();
		}
	}
	_sendReply(status, channel.extract());
}

// Hold the task across descriptor transfer even if the process exits or execs.
std::shared_ptr<dtape_task> DarlingServer::Call::retainCallingTask() const {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process || process->nsid() != _header.pid) {
		return {};
	}
	std::shared_lock lock(process->_rwlock);
	if (process->_dead || process->_pendingReplacement || !process->_dtapeTask) {
		return {};
	}
	dtape_task_retain(process->_dtapeTask);
	return {process->_dtapeTask, dtape_task_release};
}

// Upstream's split RPCs use Linux errno. The XSim fileport RPC below returns
// Darwin errno and also copies the name to the caller's output address.
void DarlingServer::Call::FileportMakeport::processCall() {
	auto task = retainCallingTask();
	uint32_t name = 0;
	int code = !task ? -ESRCH : _body.fd < 0 ? -EBADF : dtape_fileport_makeport(task.get(), &_body.fd, &name);
	_sendReply(code == -35 ? -EAGAIN : code, name);
}

void DarlingServer::Call::FileportMakefd::processCall() {
	auto task = retainCallingTask();
	int fd = -1;
	int code = task ? dtape_fileport_makefd(task.get(), _body.port_name, &fd) : -ESRCH;
	_sendReply(code == -23 || code == -12 ? -EMFILE : code, fd);
}

// one object of a shared message queue region: a sealed memfd the server keeps mapped read-write
static int makeSharedQueueObject(const char* name, size_t size, unsigned int seals, void** mapping) {
	int fd = memfd_create(name, MFD_CLOEXEC | MFD_ALLOW_SEALING);
	if (fd < 0) {
		return -errno;
	}
	if (ftruncate(fd, size) < 0) {
		int code = -errno;
		close(fd);
		return code;
	}
	void* map = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		int code = -errno;
		close(fd);
		return code;
	}
	// the server's mapping exists before F_SEAL_FUTURE_WRITE, so it stays writable while the task's can't be
	if (fcntl(fd, F_ADD_SEALS, seals) < 0) {
		int code = -errno;
		munmap(map, size);
		close(fd);
		return code;
	}
	*mapping = map;
	return fd;
};

void DarlingServer::Call::MachSqAttach::processCall() {
	int code = 0;
	int sFD = -1;
	int qFD = -1;
	void* sMap = nullptr;
	void* qMap = nullptr;

	auto task = retainCallingTask();
	if (!task) {
		_sendReply(-ESRCH, -1, -1);
		return;
	}

	// S is the server's (the task maps it read-only); Q is shared. neither can change size
	sFD = makeSharedQueueObject("darling-mach-sq-s", DSQ_S_SIZE,
		F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE | F_SEAL_SEAL, &sMap);
	if (sFD < 0) {
		code = sFD;
		sFD = -1;
	} else {
		qFD = makeSharedQueueObject("darling-mach-sq-q", DSQ_Q_SIZE,
			F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL, &qMap);
		if (qFD < 0) {
			code = qFD;
			qFD = -1;
		}
	}

	if (code == 0 && !dtape_sq_attach(task.get(), sMap, qMap)) {
		code = -EEXIST;
	}

	if (code != 0) {
		if (sMap) {
			munmap(sMap, DSQ_S_SIZE);
		}
		if (qMap) {
			munmap(qMap, DSQ_Q_SIZE);
		}
		if (sFD >= 0) {
			close(sFD);
			sFD = -1;
		}
		if (qFD >= 0) {
			close(qFD);
			qFD = -1;
		}
	}

	// the reply takes ownership of the descriptors; the task maps them and closes them
	_sendReply(code, sFD, qFD);
};

void DarlingServer::Call::Fileport::processCall() {
 int code = -22;
 uint32_t name = 0;
 int newFD = -1;
 auto thread = _thread.lock();
 auto process = thread ? thread->process() : nullptr;
 if (!process || process->nsid() != _header.pid) {
  _sendReply(-3, 0, -1); return;
 }
 dtape_task_t* task = nullptr;
 {
  std::shared_lock lock(process->_rwlock);
  if (!process->_dead && !process->_pendingReplacement && process->_dtapeTask) {
   task = process->_dtapeTask;
   dtape_task_retain(task);
  }
 }
 if (!task) { _sendReply(-3, 0, -1); return; }
 if (_body.operation == 1) {
  // The client validated the descriptor type; the received descriptor is the
  // server's reference to the caller's actual open file description.
  if (_body.fd < 0) code = -9;
  else {
   code = dtape_fileport_makeport(task, &_body.fd, &name);
   int error = 0;
   // copyout(portnamep) after the name exists, as XNU does; a bad address
   // drops that name again and reports EFAULT.
   if (!code && !process->writeMemory(_body.address, &name, sizeof(name), &error)) {
    dtape_fileport_deallocate_name(task, name);
    name = 0;
    code = -14;
   }
  }
 } else if (_body.operation == 2) {
  code = dtape_fileport_makefd(task, _body.name, &newFD);
 }
 dtape_task_release(task);
 _sendReply(code, name, newFD);
}

void DarlingServer::Call::WorkloopSyncIpc::processCall() {
 auto thread = _thread.lock();
 auto process = thread ? thread->process() : nullptr;
 if (!process || process->nsid() != _header.pid) { _sendReply(0, 3, 0); return; }
 dtape_task_t* task = nullptr;
 {
  std::shared_lock lock(process->_rwlock);
  if (!process->_dead && !process->_pendingReplacement && process->_dtapeTask) {
   task = process->_dtapeTask;
   dtape_task_retain(task);
  }
 }
 if (!task) { _sendReply(0, 3, 0); return; }
 uint64_t state = 0;
 int result = dtape_workloop_sync_ipc_validate(task, _body.name, &state);
 dtape_task_release(task);
 _sendReply(0, -result, state);
}

void DarlingServer::Call::FilesystemIdentity::processCall() {
    uint64_t epoch=0; uint32_t low=0, high=0;
    auto caller=_filesystemCaller.lock(); auto thread=_thread.lock();
    bool admitted=_filesystemShape && caller && thread && thread->process()==caller &&
        caller->id()>0 && caller->nsid()==_header.pid && !caller->isDead();
    int fd=_body.fd; _body.fd=-1;
    int error=xsimTranslateFilesystemErrno(
        filesystemRegistry.lookup(fd,admitted,_body.expected_epoch,epoch,low,high));
    _sendReply(-error,epoch,low,high);
}
