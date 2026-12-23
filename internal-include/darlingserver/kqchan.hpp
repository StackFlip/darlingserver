#ifndef _DARLINGSERVER_KQCHAN_HPP_
#define _DARLINGSERVER_KQCHAN_HPP_

#include <memory>
#include <optional>
#include <deque>

#include <darlingserver/monitor.hpp>
#include <darlingserver/message.hpp>
#include <darlingserver/duct-tape.h>
#include <darlingserver/logging.hpp>

#define NOTE_EXIT        0x80000000U
#define NOTE_FORK        0x40000000U
#define NOTE_EXEC        0x20000000U
#define NOTE_REAP        0x10000000U
#define NOTE_SIGNAL      0x08000000U
#define NOTE_EXITSTATUS  0x04000000U
#define NOTE_EXIT_DETAIL 0x02000000U
#define NOTE_TRACK       0x00000001U
#define NOTE_TRACKERR    0x00000002U
#define NOTE_CHILD       0x00000004U
#define NOTE_PDATAMASK   0x000fffffU
#define NOTE_PCTRLMASK  (~(NOTE_PDATAMASK))

namespace DarlingServer {
	class Process;
	class Thread;

	class Kqchan: public Loggable {
		friend class DarlingServer::Process;

	protected:
		uint64_t _debugID;
		std::weak_ptr<DarlingServer::Process> _process;
		std::shared_ptr<FD> _socket;
		std::shared_ptr<Monitor> _monitor;
		MessageQueue _inbox;
		MessageQueue _outbox;
		bool _canSend = true;
		bool _writableArmed = false;
		std::mutex _notificationMutex;
		bool _canSendNotification = true;
		bool _deferNotification = false;
		std::optional<Message> _deferredNotification = std::nullopt;
		std::mutex _sendingMutex;
		uint64_t _notificationCount = 0;
		// Sends the outbox again after ENOBUFS or ENOMEM, see MessageQueue::retryTimeoutMs().
		// Made the first time it is needed; guarded by _sendingMutex.
		std::shared_ptr<FD> _retryTimer;
		std::shared_ptr<Monitor> _retryMonitor;
		bool _monitoringStopped = false;

		Kqchan(std::shared_ptr<DarlingServer::Process> process);

		virtual uintptr_t _idForProcess() const;

		virtual void _processMessages();

		virtual std::shared_ptr<Kqchan> sharedFromRoot();

		void _sendNotification();
		void _sendDeferredNotification();
		void _flushOutboxLocked();
		void _armSendRetry(int milliseconds);
		// The peer is gone: stop watching the socket and the retry timer.
		void _stopMonitoring(std::shared_ptr<Monitor> socketMonitor);
		void _sendMessage(Message&& msg);
		void _sendRaw(const void* data, size_t size);

	public:
		virtual ~Kqchan();

		virtual int setup();

		void logToStream(Log::Stream& stream) const;

		class MachPort;
		class Process;
	};


	class Kqchan::MachPort: public Kqchan, public std::enable_shared_from_this<MachPort> {
	public:
		struct MachPortState;

	private:
		uint32_t _port;
		uint64_t _receiveBuffer;
		uint64_t _receiveBufferSize;
		uint64_t _savedFilterFlags;
		std::shared_ptr<MachPortState> _state;

		void _modify(uint64_t receiveBuffer, uint64_t receiveBufferSize, uint64_t savedFilterFlags, pid_t nstid);
		void _read(uint64_t defaultBuffer, uint64_t defaultBufferSize, pid_t nstid, bool stackData);

		void _notify();

		virtual void _processMessages();

		/**
		 * This method is used to check for events in an async, lock-safe manner.
		 * This is because the caller may be holding a lock on the kqchan or may even be outside a microthread,
		 * so the actual check needs to be scheduled in a kernel microthread.
		 */
		void _checkForEventsAsync();
		std::function<void()> _checkForEventsAsyncFactory();

		static void _scheduleDrain(const std::shared_ptr<MachPortState>& state);
		static bool _tryDrain(const std::shared_ptr<MachPortState>& state);
		static void _drain(const std::shared_ptr<MachPortState>& state);

	protected:
		virtual uintptr_t _idForProcess() const;

		virtual std::shared_ptr<Kqchan> sharedFromRoot();

	public:
		MachPort(std::shared_ptr<DarlingServer::Process> process, uint32_t port, uint64_t receiveBuffer, uint64_t receiveBufferSize, uint64_t savedFilterFlags);
		~MachPort();

		MachPort(const MachPort&) = delete;
		MachPort& operator=(const MachPort&) = delete;

		MachPort(MachPort&&) = delete;
		MachPort& operator=(MachPort&&) = delete;

		virtual int setup();
	};

	class Kqchan::Process: public Kqchan, public std::enable_shared_from_this<Process> {
		friend class DarlingServer::Process;

	private:
		// some events can be coalesced, but ones like NOTE_FORK and NOTE_EXIT can't be sent in a single event
		struct Event {
		public:
			uint32_t events;
			int64_t data;
			std::shared_ptr<Process> newKqchan;
		};

		pid_t _nspid;
		uint32_t _flags;
		std::mutex _mutex;
		std::deque<Event> _events;
		std::weak_ptr<DarlingServer::Process> _targetProcess;
		bool _attached = false;
		// Execs of the target up to this one happened before the attachment.
		uint64_t _execsBeforeAttach = 0;

		void _modify(uint32_t flags);
		void _read();

		void _notify(uint32_t event, int64_t data);

		virtual void _processMessages();

		/**
		 * See Kqchan::MachPort::_checkForEventsAsync(); this does the same thing for process kqchannels.
		 */
		void _checkForEventsAsync();
		std::function<void()> _checkForEventsAsyncFactory();

	protected:
		virtual uintptr_t _idForProcess() const;

		virtual std::shared_ptr<Kqchan> sharedFromRoot();

	public:
		Process(std::shared_ptr<DarlingServer::Process> process, pid_t nspid, uint32_t flags);
		~Process();

		Process(const Process&) = delete;
		Process& operator=(const Process&) = delete;

		Process(Process&&) = delete;
		Process& operator=(Process&&) = delete;

		virtual int setup();

		virtual void logToStream(Log::Stream& stream) const;
	};
};

#endif // _DARLINGSERVER_KQCHAN_HPP_
