// Copyright (C) 2026 StackFlip
//
// Runs registerListeningKqchan() and _notifyListeningKqchannels() of src/process.cpp, cut out by
// tests/host/extract-static.sh into the file named by EXEC_EVENT_INC. A kqueue that attaches to a
// process gets NOTE_EXEC for the execs that follow, and never for one that already took place.
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <vector>

#define NOTE_EXIT 0x80000000u
#define NOTE_EXEC 0x20000000u

static int fails;
#define CHECK(c, what) do { bool ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

namespace DarlingServer {
	struct Kqchan {
		uintptr_t _idForProcess() const { return reinterpret_cast<uintptr_t>(this); }
		struct Process;
	};
	struct Kqchan::Process : Kqchan {
		uint64_t _execsBeforeAttach = 0;
		std::vector<uint32_t> events;
		void _notify(uint32_t event, int64_t) { events.push_back(event); }
	};
	struct Process {
		std::shared_mutex _rwlock;
		std::unordered_map<uintptr_t, std::weak_ptr<Kqchan::Process>> _listeningKqchannels;
		uint64_t _execTransaction = 0;
		uint64_t _execCount = 0;
		bool _pendingReplacement = false;
		bool _replacementInProgress = false;
		bool execHappened = false;

		void registerListeningKqchan(std::shared_ptr<Kqchan::Process> kqchan, bool sinceFork = false);
		void _notifyListeningKqchannels(uint32_t event, int64_t data, uint64_t execCount = 0);

		// Linux ran execve(), but the server learns it from the witness.
		void _resolveExecLocked() { if (execHappened) _pendingReplacement = true; }
		void beginExec() { _execTransaction = 1; execHappened = false; }
		void checkIn() {
			uint64_t count;
			{
				std::unique_lock lock(_rwlock);
				count = ++_execCount;
				_execTransaction = 0;
				_pendingReplacement = _replacementInProgress = false;
			}
			_notifyListeningKqchannels(NOTE_EXEC, 0, count);
		}
	};
}

#include EXEC_EVENT_INC

using DarlingServer::Kqchan;
using Events = std::vector<uint32_t>;

int main() {
	{
		DarlingServer::Process process;
		auto kqchan = std::make_shared<Kqchan::Process>();
		process.registerListeningKqchan(kqchan);
		process.beginExec();
		process.execHappened = true;
		process.checkIn();
		CHECK(kqchan->events == Events{NOTE_EXEC}, "attached before the exec started: reported");
	}
	{
		DarlingServer::Process process;
		auto kqchan = std::make_shared<Kqchan::Process>();
		process.beginExec();
		process.registerListeningKqchan(kqchan);
		process.execHappened = true;
		process.checkIn();
		CHECK(kqchan->events == Events{NOTE_EXEC}, "attached before the image was replaced: reported");
	}
	{
		DarlingServer::Process process;
		auto kqchan = std::make_shared<Kqchan::Process>();
		process.beginExec();
		process.execHappened = true;
		process.registerListeningKqchan(kqchan);
		process.checkIn();
		CHECK(kqchan->events.empty(), "attached after the image was replaced: not reported");
		process.beginExec();
		process.execHappened = true;
		process.checkIn();
		CHECK(kqchan->events == Events{NOTE_EXEC}, "the next exec is reported once");
		process._notifyListeningKqchannels(NOTE_EXIT, 0);
		CHECK((kqchan->events == Events{NOTE_EXEC, NOTE_EXIT}), "the exit is reported");
	}
	{
		DarlingServer::Process process;
		auto kqchan = std::make_shared<Kqchan::Process>();
		process._replacementInProgress = true;
		process.registerListeningKqchan(kqchan);
		process.checkIn();
		CHECK(kqchan->events.empty(), "attached while the new image checks in: not reported");
	}
	{
		DarlingServer::Process process;
		auto late = std::make_shared<Kqchan::Process>();
		auto tracked = std::make_shared<Kqchan::Process>();
		process.beginExec();
		process.execHappened = true;
		process.registerListeningKqchan(tracked, true);
		process.registerListeningKqchan(late);
		process.checkIn();
		CHECK(tracked->events == Events{NOTE_EXEC}, "a tracked child reports every exec since its fork");
		CHECK(late->events.empty(), "another kqueue on the same child does not");
	}
	return fails ? 1 : 0;
}
