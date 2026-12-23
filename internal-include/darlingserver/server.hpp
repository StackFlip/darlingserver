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

#ifndef _DARLINGSERVER_SERVER_HPP_
#define _DARLINGSERVER_SERVER_HPP_

#include <string>
#include <sys/epoll.h>
#include <thread>
#include <atomic>
#include <variant>
#include <unordered_map>

#include <darlingserver/message.hpp>
#include <darlingserver/workers.hpp>
#include <darlingserver/call.hpp>
#include <darlingserver/registry.hpp>
#include <darlingserver/utility.hpp>
#include <darlingserver/monitor.hpp>

namespace DarlingServer {
	// xsim: connect the IOKit power root domain to its host bridge, if configured.
	void xsimIOKitPowerStart();

	// throws when a socket at this path cannot be bound, because it does not fit in sockaddr_un::sun_path
	void checkSocketPathLength(const std::string& path);

	// NOTE: server instances MUST be created with `new` rather than as a normal local/stack variable
	class Server {
		friend class Monitor;

	private:
		int _listenerSocket;
		std::string _prefix;
		std::string _socketPath;
		int _epollFD;
		MessageQueue _inbox;
		MessageQueue _outbox;
		using WorkItem = std::variant<std::shared_ptr<Thread>, std::function<void()>>;
		WorkQueue<WorkItem> _workQueue;
		bool _canRead = false;
		bool _canWrite = true;
		bool _listenerOutArmed = false;
		bool _wakeupArmed = true;
		bool _wakeupFired = false;
		int _wakeupFD;

		uint64_t _startNs = 0;
		// set by the SIGUSR1 handler (see `requestStateDump`), acted on by the main loop; the eventfd is written
		// from the handler, so it is kept where the handler can read it without a lock
		static inline std::atomic<bool> _stateDumpRequested{false};
		static inline std::atomic<int> _stateDumpWakeFD{-1};
		void _dumpState();
		int _timerFD;
		uint64_t _currentTimerDeadline = 0;
		std::mutex _timerLock;
		std::unordered_map<Monitor*, std::shared_ptr<Monitor>> _monitors;
		std::vector<std::shared_ptr<Monitor>> _monitorsWaitingToDie;
		std::atomic<bool> _hasMonitorsWaitingToDie{false};
		std::mutex _monitorsLock;

		void _dropMonitorThatThrew(std::shared_ptr<Monitor> monitor, const char* what);

		void _worker(WorkItem item);

		friend struct ::DTapeHooks;

	public:
		Server(std::string prefix);
		~Server();

		Server(const Server&) = delete;
		Server& operator=(const Server&) = delete;
		Server(Server&&) = delete;
		Server& operator=(Server&&) = delete;

		void start();
		static void requestProfileDump();

		/**
		 * CLOCK_MONOTONIC in nanoseconds. Shared with Thread, which stamps a call's start time with it.
		 */
		static uint64_t monotonicNs();

		void monitorProcess(std::shared_ptr<Process> process);

		std::string prefix() const;

		static Server& sharedInstance();

		void scheduleInline(std::function<void()> work);
		void scheduleThread(std::shared_ptr<Thread> thread);
		void dispatchRingCall(std::shared_ptr<Thread> thread);

		void addMonitor(std::shared_ptr<Monitor> monitor);
		void removeMonitor(std::shared_ptr<Monitor> monitor);

		void sendMessage(Message&& message);
		void sendRawReply(const Address& address, const void* data, size_t size, uint64_t done = 0);
		void sendRawReplyWithFd(const Address& address, const void* data, size_t size, int fd);

		/**
		 * Asks the main loop to log the state of every thread. Async-signal-safe: it stores an atomic and writes an eventfd.
		 */
		static void requestStateDump();

		/**
		 * Inbound messages dropped because `Call::callFromMessage` threw (main loop only; read it from there).
		 */
		static uint64_t unroutableDropCount();
	};
};

#endif // _DARLINGSERVER_SERVER_HPP_
