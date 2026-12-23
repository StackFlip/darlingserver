#include <darlingserver/kqchan.hpp>
#include <darlingserver/server.hpp>
#include <darlingserver/rpc-supplement.h>
#include <darlingserver/thread.hpp>
#include <darlingserver/exit_status.hpp>
#include <darlingserver/logging.hpp>

#include <sys/socket.h>
#include <sys/timerfd.h>
#include <fcntl.h>
#include <atomic>
#include <cstring>
#include <cerrno>

static DarlingServer::Log kqchanLog("kqchan");
static DarlingServer::Log kqchanMachPortLog("kqchan:mach_port");
static DarlingServer::Log kqchanProcLog("kqchan:proc");
static std::atomic_uint64_t kqchanDebugIDCounter = 0;

//
// base class
//

DarlingServer::Kqchan::Kqchan(std::shared_ptr<DarlingServer::Process> process):
	_debugID(kqchanDebugIDCounter++),
	_process(process)
{
	kqchanLog.debug() << *this << ": Constructing kqchan" << kqchanLog.endLog;
};

DarlingServer::Kqchan::~Kqchan() {
	kqchanLog.debug() << *this << ": Destroying kqchan" << kqchanLog.endLog;

	// A channel freed because its process died never reaches _stopMonitoring().
	if (_retryMonitor) {
		try {
			Server::sharedInstance().removeMonitor(_retryMonitor);
		} catch (const std::exception& e) {
			kqchanLog.error() << "Failed to remove the send retry monitor of a destroyed kqchan: " << e.what() << kqchanLog.endLog;
		}
	}
};

uintptr_t DarlingServer::Kqchan::_idForProcess() const {
	throw std::runtime_error("must be overridden in derived class");
};

void DarlingServer::Kqchan::_processMessages() {
	throw std::runtime_error("must be overridden in derived class");
};

std::shared_ptr<DarlingServer::Kqchan> DarlingServer::Kqchan::sharedFromRoot() {
	throw std::runtime_error("must be overridden in derived class");
};

int DarlingServer::Kqchan::setup() {
	int fds[2];

	kqchanLog.debug() << *this << ": Setting up kqchan" << kqchanLog.endLog;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds) < 0) {
		int ret = errno;
		kqchanLog.debug() << "Failed to create socket pair" << kqchanLog.endLog;
		throw std::system_error(ret, std::generic_category());
	}

	// we'll keep fds[0] and give fds[1] away
	_socket = std::make_shared<FD>(fds[0]);

	kqchanLog.debug() << *this << ": Keeping socket " << fds[0] << " and giving away " << fds[1] << kqchanLog.endLog;

	// set O_NONBLOCK on our socket
	if (fcntl(_socket->fd(), F_SETFL, O_NONBLOCK) < 0) {
		int ret = errno;
		throw std::system_error(ret, std::generic_category());
	}

	std::weak_ptr<Kqchan> weakThis = sharedFromRoot();

	_canSend = true;
	_writableArmed = false;

	_monitor = std::make_shared<Monitor>(_socket, Monitor::Event::Readable | Monitor::Event::HangUp, true, false, [weakThis](std::shared_ptr<Monitor> monitor, Monitor::Event event) {
		auto self = weakThis.lock();

		if (!self) {
			return;
		}

		kqchanLog.debug() << *self << ": Got event(s) on socket: " << static_cast<uint64_t>(event) << kqchanLog.endLog;

		if (static_cast<uint64_t>(event & Monitor::Event::HangUp) != 0) {
			// socket hangup (peer closed their socket)

			kqchanLog.debug() << *self << ": Peer hung up their socket; cleaning up monitor and kqchan" << kqchanLog.endLog;

			// stop monitoring the socket (we're not gonna get any more events out of it)
			self->_stopMonitoring(monitor);

			// and unregister ourselves from the process (if it still exists)
			// (which means the instance should be freed once we return)
			if (auto process = self->_process.lock()) {
				process->unregisterKqchan(self);
			}

			// no need to process any other events that may have occurred
			return;
		}

		if (static_cast<uint64_t>(event & Monitor::Event::Readable) != 0) {
			// incoming messages

			kqchanLog.debug() << *self << ": socket has pending incoming messages" << kqchanLog.endLog;

			// receive them all
			while (self->_inbox.receiveMany(self->_socket->fd()));

			// process the messages
			self->_processMessages();
		}

		if (static_cast<uint64_t>(event & Monitor::Event::Writable) != 0) {
			// we can now send messages again;
			// send as many messages as we can

			std::unique_lock lock(self->_sendingMutex);

			kqchanLog.debug() << *self << ": socket is now writable; sending all pending outgoing messages" << kqchanLog.endLog;
			self->_flushOutboxLocked();
		}
	});

	_outbox.setMessageArrivalNotificationCallback([this]() {
		std::unique_lock lock(_sendingMutex);

		kqchanLog.debug() << *this << ": Got messages to send, attempting to send them" << kqchanLog.endLog;

		_flushOutboxLocked();
	});

	DarlingServer::Server::sharedInstance().addMonitor(_monitor);

	return fds[1];
};

void DarlingServer::Kqchan::_flushOutboxLocked() {
	do {
		_canSend = _outbox.sendMany(_socket->fd());
	} while (_canSend && !_outbox.empty());

	const int retryMs = _outbox.retryTimeoutMs();
	if (retryMs >= 0) {
		try {
			_armSendRetry(retryMs);
		} catch (const std::exception& e) {
			// The next message pushed still sends the outbox.
			kqchanLog.error() << *this << ": Cannot arm the send retry timer: " << e.what() << kqchanLog.endLog;
		}
	}

	const bool wantWritable = !_canSend && retryMs < 0;
	if (wantWritable != _writableArmed && _monitor) {
		_writableArmed = wantWritable;
		_monitor->setEvents(
			wantWritable
				? (Monitor::Event::Readable | Monitor::Event::Writable | Monitor::Event::HangUp)
				: (Monitor::Event::Readable | Monitor::Event::HangUp),
			true,
			false);
	}
};

// The caller holds _sendingMutex.
void DarlingServer::Kqchan::_armSendRetry(int milliseconds) {
	if (_monitoringStopped) {
		return;
	}

	if (!_retryTimer) {
		int fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);

		if (fd < 0) {
			throw std::system_error(errno, std::generic_category(), "Failed to create the send retry timer");
		}

		auto timer = std::make_shared<FD>(fd);
		std::weak_ptr<Kqchan> weakThis = sharedFromRoot();
		auto monitor = std::make_shared<Monitor>(timer, Monitor::Event::Readable, false, false, [weakThis](std::shared_ptr<Monitor> timerMonitor, Monitor::Event event) {
			auto self = weakThis.lock();

			if (!self) {
				return;
			}

			// Clear the expiration, or the level-triggered monitor keeps firing.
			uint64_t expirations;
			if (read(timerMonitor->fd()->fd(), &expirations, sizeof(expirations)) < 0 && errno != EAGAIN) {
				kqchanLog.error() << *self << ": Failed to read the send retry timer: " << strerror(errno) << kqchanLog.endLog;
			}

			std::unique_lock lock(self->_sendingMutex);
			self->_flushOutboxLocked();
		});

		Server::sharedInstance().addMonitor(monitor);

		_retryTimer = std::move(timer);
		_retryMonitor = std::move(monitor);
	}

	struct itimerspec spec = {};
	spec.it_value.tv_nsec = milliseconds * 1000000L;

	if (timerfd_settime(_retryTimer->fd(), 0, &spec, nullptr) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to arm the send retry timer");
	}
};

void DarlingServer::Kqchan::_stopMonitoring(std::shared_ptr<Monitor> socketMonitor) {
	std::shared_ptr<Monitor> retryMonitor;

	{
		std::unique_lock lock(_sendingMutex);
		_monitoringStopped = true;
		retryMonitor = std::move(_retryMonitor);
	}

	Server::sharedInstance().removeMonitor(socketMonitor);

	if (retryMonitor) {
		Server::sharedInstance().removeMonitor(retryMonitor);
	}
};

void DarlingServer::Kqchan::_sendRaw(const void* data, size_t size) {
	if (!data || size == 0) {
		return;
	}
	{
		std::unique_lock lock(_sendingMutex);
		if (_canSend && !_outbox.hasQueuedFast()) {
			ssize_t written;
			do {
				written = ::send(_socket->fd(), data, size, MSG_DONTWAIT | MSG_NOSIGNAL);
			} while (written < 0 && errno == EINTR);
			if (written == static_cast<ssize_t>(size) ||
			    (written < 0 && (errno == EPIPE || errno == ECONNREFUSED))) {
				return;
			}
		}
	}
	Message msg(size, 0);
	std::memcpy(msg.data().data(), data, size);
	_outbox.push(std::move(msg));
};

void DarlingServer::Kqchan::_sendMessage(Message&& msg) {
	{
		std::unique_lock lock(_sendingMutex);
		if (_canSend && !_outbox.hasQueuedFast() && _outbox.trySendDirect(_socket->fd(), msg)) {
			return;
		}
	}
	_outbox.push(std::move(msg));
};

void DarlingServer::Kqchan::_sendNotification() {
	std::unique_lock lock(_notificationMutex);

	kqchanLog.debug() << *this << ": received request to send notification" << kqchanLog.endLog;

	if (!_canSendNotification) {
		// we've already sent our peer a notification that they haven't acknowledged yet;
		// let's not send another and needlessly clog up the socket
		kqchanLog.debug() << *this << ": earlier notification has not yet been acknowledged; not sending another notification" << kqchanLog.endLog;
		return;
	}

	kqchanLog.debug() << *this << ": sending notification " << _notificationCount << kqchanLog.endLog;

	// now that we're sending the notification, we shouldn't send another one until our peer acknowledges this one
	_canSendNotification = false;

	Message msg(sizeof(dserver_kqchan_call_notification_t), 0);

	auto notification = reinterpret_cast<dserver_kqchan_call_notification_t*>(msg.data().data());
	notification->header.number = dserver_kqchan_msgnum_notification;
	notification->header.pid = 0;
	notification->header.tid = 0;

	if (_deferNotification) {
		_deferredNotification = std::move(msg);
	} else {
		lock.unlock(); // the outbox has its own lock
		_sendMessage(std::move(msg));
	}
};

void DarlingServer::Kqchan::_sendDeferredNotification() {
	std::unique_lock lock(_notificationMutex);

	_deferNotification = false;

	if (_deferredNotification) {
		Message notification(std::move(*_deferredNotification));
		_deferredNotification = std::nullopt;

		lock.unlock(); // the outbox has its own lock
		_sendMessage(std::move(notification));
	}
};

void DarlingServer::Kqchan::logToStream(Log::Stream& stream) const {
	auto proc = _process.lock();
	stream << "[KQ:" << _debugID << ":";
	if (proc) {
		stream << *proc;
	} else {
		stream << "<null>";
	}
	stream << "]";
};

//
// mach port
//

DarlingServer::Kqchan::MachPort::MachPort(std::shared_ptr<DarlingServer::Process> process, uint32_t port, uint64_t receiveBuffer, uint64_t receiveBufferSize, uint64_t savedFilterFlags):
	Kqchan(process),
	_port(port),
	_receiveBuffer(receiveBuffer),
	_receiveBufferSize(receiveBufferSize),
	_savedFilterFlags(savedFilterFlags)
{
	kqchanMachPortLog.debug() << *this << ": Constructing Mach port kqchan" << kqchanMachPortLog.endLog;
};

struct DarlingServer::Kqchan::MachPort::MachPortState {
	struct Op {
		enum class Kind {
			Modify,
			Read,
			Destroy,
		};
		Kind kind = Kind::Modify;
		std::shared_ptr<MachPort> owner;
		std::shared_ptr<Thread> thread;
		uint64_t arg0 = 0;
		uint64_t arg1 = 0;
		uint64_t arg2 = 0;
		// Read only: the buffer is a stack that the message fills from its end (KEVENT_FLAG_STACK_DATA)
		bool stackData = false;

		dserver_kqchan_msgnum_t readNumber() const {
			return stackData ? dserver_kqchan_msgnum_mach_port_read_stack : dserver_kqchan_msgnum_mach_port_read;
		};
	};

	dtape_kqchan_mach_port_t* dtapeKqchan = nullptr;
	uint64_t debugID = 0;
	std::mutex mutex;
	std::deque<Op> queue;
	bool draining = false;
};

DarlingServer::Kqchan::MachPort::~MachPort() {
	kqchanMachPortLog.debug() << *this << ": Destroying Mach port kqchan" << kqchanMachPortLog.endLog;

	if (_state && _state->dtapeKqchan) {
		// disable notifications so that `this` won't be used after we're destroyed
		dtape_kqchan_mach_port_disable_notifications(_state->dtapeKqchan);

		bool shouldSchedule = false;
		{
			std::lock_guard<std::mutex> lock(_state->mutex);
			MachPortState::Op op;
			op.kind = MachPortState::Op::Kind::Destroy;
			_state->queue.push_back(std::move(op));
			if (!_state->draining) {
				_state->draining = true;
				shouldSchedule = true;
			}
		}
		if (shouldSchedule) {
			_scheduleDrain(_state);
		}
	}
};

uintptr_t DarlingServer::Kqchan::MachPort::_idForProcess() const {
	return reinterpret_cast<uintptr_t>(this);
};

std::shared_ptr<DarlingServer::Kqchan> DarlingServer::Kqchan::MachPort::sharedFromRoot() {
	return shared_from_this();
};

int DarlingServer::Kqchan::MachPort::setup() {
	auto proc = _process.lock();

	if (!proc) {
		throw std::system_error(ESRCH, std::generic_category());
	}

	kqchanMachPortLog.debug() << *this << ": Setting up Mach port kqchan" << kqchanMachPortLog.endLog;

	_state = std::make_shared<MachPortState>();
	_state->debugID = _debugID;
	// NOTE: the duct-taped kqchan will never notify us after we die
	//       since we disable notifications upon destruction,
	//       so using `this` here is safe
	_state->dtapeKqchan = dtape_kqchan_mach_port_create(proc->_dtapeTask, _port, _receiveBuffer, _receiveBufferSize, _savedFilterFlags, [](void* context) {
		auto self = reinterpret_cast<MachPort*>(context);
		self->_notify();
	}, this);
	if (!_state->dtapeKqchan) {
		kqchanMachPortLog.debug() << *this << ": Failed to create duct-taped Mach port kqchan for port " << _port << kqchanMachPortLog.endLog;
		throw std::system_error(ESRCH, std::generic_category());
	}

	int fd = Kqchan::setup();

	if (dtape_kqchan_mach_port_has_events(_state->dtapeKqchan)) {
		// if we already have an event, notify the kqchan;
		// this will simply enqueue a message to be sent to the peer.
		// since our libkqueue filter uses level-triggered epoll,
		// our peer will immediately see there's an event available when it starts waiting.
		_notify();
	}

	return fd;
};

void DarlingServer::Kqchan::MachPort::_processMessages() {
	while (auto msg = _inbox.pop()) {
		if (msg->data().size() < sizeof(dserver_kqchan_callhdr_t)) {
			throw std::invalid_argument("Message buffer was too small for kqchan call header");
		}

		auto callhdr = reinterpret_cast<dserver_kqchan_callhdr_t*>(msg->data().data());

		switch (callhdr->number) {
			case dserver_kqchan_msgnum_mach_port_modify: {
				if (msg->data().size() < sizeof(dserver_kqchan_call_mach_port_modify_t)) {
					throw std::invalid_argument("Message buffer was too small for dserver_kqchan_msgnum_mach_port_modify");
				}

				auto modify = reinterpret_cast<dserver_kqchan_call_mach_port_modify_t*>(callhdr);

				_modify(modify->receive_buffer, modify->receive_buffer_size, modify->saved_filter_flags, modify->header.tid);
			} break;

			case dserver_kqchan_msgnum_mach_port_read:
			case dserver_kqchan_msgnum_mach_port_read_stack: {
				if (msg->data().size() < sizeof(dserver_kqchan_call_mach_port_read_t)) {
					throw std::invalid_argument("Message buffer was too small for dserver_kqchan_call_mach_port_read");
				}

				auto read = reinterpret_cast<dserver_kqchan_call_mach_port_read_t*>(callhdr);

				_read(read->default_buffer, read->default_buffer_size, read->header.tid,
					callhdr->number == dserver_kqchan_msgnum_mach_port_read_stack);
			} break;

			default:
				throw std::invalid_argument("Unknown/invalid kqchan msgnum");
		}
	}
};

void DarlingServer::Kqchan::MachPort::_scheduleDrain(const std::shared_ptr<MachPortState>& state) {
	Server::sharedInstance().scheduleInline([state] {
		// Keep draining true across handoff. No second consumer may pass
		// the first operation that needs a retained stack.
		if (!_tryDrain(state)) Thread::kernelAsync([state] { _drain(state); });
	});
};

bool DarlingServer::Kqchan::MachPort::_tryDrain(const std::shared_ptr<MachPortState>& state) {
	using Kind = MachPortState::Op::Kind;
	for (;;) {
		std::unique_lock lock(state->mutex, std::try_to_lock);
		if (!lock) return false;
		if (state->queue.empty()) {
			state->draining = false;
			return true;
		}

		auto& front = state->queue.front();
		if (!state->dtapeKqchan || front.kind == Kind::Destroy) return false;
		bool more = false, filled = false;
		dserver_kqchan_reply_mach_port_read_t read{};
		if (front.kind == Kind::Modify) {
			if (!dtape_kqchan_mach_port_try_modify(state->dtapeKqchan, front.arg0,
			    front.arg1, front.arg2, &more)) return false;
		} else if (!dtape_kqchan_mach_port_try_fill(state->dtapeKqchan, &read, &filled, &more)) {
			return false;
		}
		auto op = std::move(front);
		state->queue.pop_front();
		lock.unlock();

		if (op.kind == Kind::Modify) {
			dserver_kqchan_reply_mach_port_modify_t reply{};
			reply.header.number = dserver_kqchan_msgnum_mach_port_modify;
			op.owner->_sendRaw(&reply, sizeof(reply));
		} else {
			read.header.number = op.readNumber();
			read.header.code = filled ? 0 : 0xdead;
			op.owner->_sendRaw(&read, sizeof(read));
		}
		if (more) op.owner->_notify();
		if (op.kind == Kind::Read) op.owner->_sendDeferredNotification();
	}
};

void DarlingServer::Kqchan::MachPort::_drain(const std::shared_ptr<MachPortState>& state) {
	while (true) {
		MachPortState::Op op;
		{
			std::lock_guard<std::mutex> lock(state->mutex);
			if (state->queue.empty()) {
				state->draining = false;
				return;
			}
			op = std::move(state->queue.front());
			state->queue.pop_front();
		}

		if (!state->dtapeKqchan) {
			continue;
		}
		if (op.kind == MachPortState::Op::Kind::Destroy) {
			kqchanMachPortLog.debug() << "Destroying duct-taped Mach port kqchan with ID " << state->debugID << kqchanMachPortLog.endLog;
			dtape_kqchan_mach_port_destroy(state->dtapeKqchan);
			state->dtapeKqchan = nullptr;
			continue;
		}

		bool hasMoreEvents = false;
		if (op.kind == MachPortState::Op::Kind::Modify) {
			auto runner = Thread::currentThread();
			runner->impersonate(op.thread);
			dtape_kqchan_mach_port_modify(state->dtapeKqchan, op.arg0, op.arg1, op.arg2, &hasMoreEvents);
			runner->impersonate(nullptr);
			dserver_kqchan_reply_mach_port_modify_t reply{};
			reply.header.number = dserver_kqchan_msgnum_mach_port_modify;
			op.owner->_sendRaw(&reply, sizeof(reply));
			if (hasMoreEvents) {
				op.owner->_notify();
			}
			continue;
		}

		dserver_kqchan_reply_mach_port_read_t reply{};
		reply.header.code = 0;
		reply.header.number = op.readNumber();
		if (!op.thread->fillMachPortChannel(state->dtapeKqchan, &reply, op.arg0, op.arg1, op.stackData, &hasMoreEvents)) {
			kqchanMachPortLog.debug() << *op.owner << ": no events to read" << kqchanMachPortLog.endLog;
			reply.header.code = 0xdead;
		}

		op.owner->_sendRaw(&reply, sizeof(reply));
		if (hasMoreEvents) {
			op.owner->_notify();
		}
		op.owner->_sendDeferredNotification();
	}
};

void DarlingServer::Kqchan::MachPort::_modify(uint64_t receiveBuffer, uint64_t receiveBufferSize, uint64_t savedFilterFlags, pid_t nstid) {
	kqchanMachPortLog.debug() << *this << ": Received modification request with {receiveBuffer=" << receiveBuffer << ",receiveBufferSize=" << receiveBufferSize << ",savedFilterFlags=" << savedFilterFlags << "}" << kqchanMachPortLog.endLog;

	auto maybeThread = threadRegistry().lookupEntryByNSID(nstid);

	if (!maybeThread) {
		throw std::runtime_error("No thread for Mach port kqchan modification?");
	}

	auto thread = *maybeThread;
	auto self = shared_from_this();
	bool shouldSchedule = false;
	{
		std::lock_guard<std::mutex> lock(_state->mutex);
		MachPortState::Op op;
		op.kind = MachPortState::Op::Kind::Modify;
		op.owner = std::move(self);
		op.thread = std::move(thread);
		op.arg0 = receiveBuffer;
		op.arg1 = receiveBufferSize;
		op.arg2 = savedFilterFlags;
		_state->queue.push_back(std::move(op));
		if (!_state->draining) {
			_state->draining = true;
			shouldSchedule = true;
		}
	}
	if (shouldSchedule) {
		_scheduleDrain(_state);
	}
};

void DarlingServer::Kqchan::MachPort::_read(uint64_t defaultBuffer, uint64_t defaultBufferSize, pid_t nstid, bool stackData) {
	kqchanMachPortLog.debug() << *this << ": received read request with {defaultBuffer=" << defaultBuffer << ",defaultBufferSize=" << defaultBufferSize << "}" << kqchanMachPortLog.endLog;

	{
		// our peer has acknowledged our notification by asking for the pending messages;
		// we can now send a notification again if we receive more data
		std::unique_lock lock(_notificationMutex);
		kqchanMachPortLog.debug() << *this << ": received acknowledgement (implicitly via read) for notification " << _notificationCount++ << "; notifications may now be sent" << kqchanMachPortLog.endLog;
		_canSendNotification = true;

		// defer future notifications until we send our reply.
		// we do it this way because:
		// 1) if we don't defer them and just send them right now,
		//    a notification may be sent before we send our reply,
		//    leading to out-of-order messages in the channel (which
		//    causes an abort on the client side).
		// 2) if we instead move the `_canSendNotification` update to after
		//    we send the reply, we may miss a notification for an event
		//    that occurred right after we generated the reply but before
		//    we updated `_canSendNotification`.
		// with this approach (notification deferral), channel messages are kept in-order
		// and we don't miss any notifications. worst case scenario, we might send
		// a duplicate notification for an event that occurred right after this update
		// but before we generate the reply; in that case, the client will simply try to read
		// the duplicate event but we won't have anything and we'll tell it to drop the event.
		_deferNotification = true;
	}

	auto maybeThread = threadRegistry().lookupEntryByNSID(nstid);

	auto process = _process.lock();
	if (!process || !maybeThread || (*maybeThread)->process() != process) {
		throw std::runtime_error("Unknown Mach port channel reader");
	}

	auto thread = *maybeThread;
	auto self = shared_from_this();
	bool shouldSchedule = false;
	{
		std::lock_guard<std::mutex> lock(_state->mutex);
		MachPortState::Op op;
		op.kind = MachPortState::Op::Kind::Read;
		op.owner = std::move(self);
		op.thread = std::move(thread);
		op.arg0 = defaultBuffer;
		op.arg1 = defaultBufferSize;
		op.stackData = stackData;
		_state->queue.push_back(std::move(op));
		if (!_state->draining) {
			_state->draining = true;
			shouldSchedule = true;
		}
	}
	if (shouldSchedule) {
		_scheduleDrain(_state);
	}
};

void DarlingServer::Kqchan::MachPort::_notify() {
	_sendNotification();
};

void DarlingServer::Kqchan::MachPort::_checkForEventsAsync() {
	Thread::kernelAsync([weakSelf = weak_from_this()]() {
		auto self = weakSelf.lock();
		if (!self || !self->_state || !self->_state->dtapeKqchan) {
			return;
		}
		// if we have more events ready, notify our peer
		if (dtape_kqchan_mach_port_has_events(self->_state->dtapeKqchan)) {
			self->_notify();
		}
	});
};

std::function<void()> DarlingServer::Kqchan::MachPort::_checkForEventsAsyncFactory() {
	return [weakSelf = weak_from_this()]() {
		auto self = weakSelf.lock();
		if (!self) {
			return;
		}
		self->_checkForEventsAsync();
	};
};

//
// process
//
// TODO: NOTE_REAP
//

DarlingServer::Kqchan::Process::Process(std::shared_ptr<DarlingServer::Process> process, pid_t nspid, uint32_t flags):
	Kqchan(process),
	_nspid(nspid),
	_flags(flags)
{
	kqchanProcLog.debug() << *this << ": Constructing process kqchan" << kqchanProcLog.endLog;
};

DarlingServer::Kqchan::Process::~Process() {
	kqchanProcLog.debug() << *this << ": Destroying process kqchan" << kqchanProcLog.endLog;

	if (auto targetProcess = _targetProcess.lock()) {
		targetProcess->unregisterListeningKqchan(_idForProcess());
	}
};

uintptr_t DarlingServer::Kqchan::Process::_idForProcess() const {
	return reinterpret_cast<uintptr_t>(this);
};

std::shared_ptr<DarlingServer::Kqchan> DarlingServer::Kqchan::Process::sharedFromRoot() {
	return shared_from_this();
};

int DarlingServer::Kqchan::Process::setup() {
	kqchanProcLog.debug() << *this << ": Setting up process kqchan" << kqchanProcLog.endLog;

	auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_nspid);
	if (!maybeTargetProcess) {
		kqchanProcLog.debug() << *this << ": Failed to create process kqchan for PID " << _nspid << kqchanProcLog.endLog;
		throw std::system_error(ESRCH, std::generic_category());
	}

	auto targetProcess = *maybeTargetProcess;

	if ((_flags & NOTE_REAP) != 0) {
		throw std::system_error(ENOTSUP, std::generic_category());
	}

	// Signal subscriptions are in-process only. The low byte is the signal
	// number in this internal channel mode, not EVFILT_PROC tracking flags.
	if (_flags & NOTE_SIGNAL) {
		if ((_flags & ~0x080000ffU) || !(_flags & 0xff) || (_flags & 0xff) >= 32) {
			throw std::system_error(EINVAL, std::generic_category());
		}
		if (targetProcess != _process.lock()) {
			throw std::system_error(EPERM, std::generic_category());
		}
	}


	_targetProcess = targetProcess;

	int fd = Kqchan::setup();

	{
		std::unique_lock lock(_mutex);
		if (!_attached) {
			targetProcess->registerListeningKqchan(shared_from_this());
			_attached = true;
		}
		if (!_events.empty()) {
			_sendNotification();
		}
	}

	return fd;
};

void DarlingServer::Kqchan::Process::_processMessages() {
	while (auto msg = _inbox.pop()) {
		if (msg->data().size() < sizeof(dserver_kqchan_callhdr_t)) {
			throw std::invalid_argument("Message buffer was too small for kqchan call header");
		}

		auto callhdr = reinterpret_cast<dserver_kqchan_callhdr_t*>(msg->data().data());

		switch (callhdr->number) {
			case dserver_kqchan_msgnum_proc_modify: {
				if (msg->data().size() < sizeof(dserver_kqchan_call_proc_modify_t)) {
					throw std::invalid_argument("Message buffer was too small for dserver_kqchan_call_proc_modify_");
				}

				auto modify = reinterpret_cast<dserver_kqchan_call_proc_modify_t*>(callhdr);

				_modify(modify->flags);
			} break;

			case dserver_kqchan_msgnum_proc_read: {
				if (msg->data().size() < sizeof(dserver_kqchan_call_proc_read_t)) {
					throw std::invalid_argument("Message buffer was too small for dserver_kqchan_call_proc_read");
				}

				auto read = reinterpret_cast<dserver_kqchan_call_proc_read_t*>(callhdr);

				_read();
			} break;

			default:
				throw std::invalid_argument("Unknown/invalid kqchan msgnum");
		}
	}
};

void DarlingServer::Kqchan::Process::_modify(uint32_t flags) {
	std::unique_lock lock(_mutex);

	const bool invalidSignalChange = ((flags | _flags) & NOTE_SIGNAL) && flags != _flags;
	const bool unsupportedFlags = (flags & NOTE_REAP) != 0;
	if (!invalidSignalChange && !unsupportedFlags) _flags = flags;

	Message msg(sizeof(dserver_kqchan_reply_proc_modify_t), 0, _checkForEventsAsyncFactory());

	auto reply = reinterpret_cast<dserver_kqchan_reply_proc_modify_t*>(msg.data().data());

	reply->header.number = dserver_kqchan_msgnum_proc_modify;
	reply->header.code = invalidSignalChange ? -EINVAL : (unsupportedFlags ? -ENOTSUP : 0);

	kqchanProcLog.debug() << *this << ": Sending modification reply/acknowledgement" << kqchanProcLog.endLog;

	lock.unlock(); // the outbox has its own lock
	_sendMessage(std::move(msg));
};

void DarlingServer::Kqchan::Process::_read() {
	auto listeningProcess = _process.lock();

	if (!listeningProcess) {
		// if the listening process is dead, log it and ignore the request (no one's listening for the reply anyways)
		kqchanProcLog.warning() << *this << ": received read request after listening process died" << kqchanProcLog.endLog;
		return;
	}

	kqchanProcLog.debug() << *this << ": received read request" << kqchanProcLog.endLog;

	{
		// our peer has acknowledged our notification by asking for the pending messages;
		// we can now send a notification again if we receive more data
		std::unique_lock lock(_notificationMutex);
		kqchanProcLog.debug() << *this << ": received acknowledgement (implicitly via read) for notification " << _notificationCount++ << "; notifications may now be sent" << kqchanProcLog.endLog;
		_canSendNotification = true;

		// see MachPort::_read() for why we defer notifications
		_deferNotification = true;
	}

	std::unique_lock lock(_mutex, std::defer_lock);
	Message msg(sizeof(dserver_kqchan_reply_proc_read_t), 0, _checkForEventsAsyncFactory());
	auto reply = reinterpret_cast<dserver_kqchan_reply_proc_read_t*>(msg.data().data());

	reply->header.number = dserver_kqchan_msgnum_proc_read;
	reply->header.code = 0;
	reply->data = 0;
	reply->fflags = 0;

	while (true) {
		lock.lock();

		if (_events.empty()) {
			lock.unlock();

			// if we don't have any events, tell our peer
			kqchanProcLog.debug() << *this << ": no events to read" << kqchanProcLog.endLog;

			reply->header.code = 0xdead;
			break;
		} else {
			auto event = std::move(_events.front());
			_events.pop_front();

			auto savedFlags = _flags;

			// drop the lock; we don't need it to set up the new kqchan or to discard it, nor to push the message to the outbox.
			// additionally, we don't want to hold it if we decide to drop the new kqchan, since that takes its own set of locks
			// when dying (and the fewer active locks we hold concurrently, the better)
			lock.unlock();

			Xsim::maskProcReadExitReply(event.events, savedFlags, event.data, reply->fflags, reply->data);

			if (reply->fflags == 0) {
				// if this event contains no events that the user is interested in, drop it
				kqchanProcLog.debug() << *this << ": event does not contain any events the user is interested in; dropping event" << kqchanProcLog.endLog;
				continue;
			}

			if (savedFlags & NOTE_SIGNAL) {
				// The signal branch already validated the signal number and stores
				// the real number of observations in data. No child tracking.
				break;
			}

			if (savedFlags & NOTE_TRACK) {
				if (event.newKqchan) {
					try {
						FD newKqchanSocket(event.newKqchan->setup());

						// no errors SHOULD be thrown from this point forward

						// give the new kqchan the most recent flags we have
						{
							std::unique_lock lock(event.newKqchan->_mutex);
							event.newKqchan->_flags = savedFlags;
						}

						listeningProcess->registerKqchan(event.newKqchan);
						msg.pushDescriptor(newKqchanSocket.extract());

						kqchanProcLog.debug() << *this << ": new process kqchan setup for child process and being returned" << kqchanProcLog.endLog;
					} catch (...) {
						kqchanProcLog.error() << *this << ": failed to setup new kqchan for child process" << kqchanProcLog.endLog;
						reply->fflags |= NOTE_TRACKERR;
					}
				} else if (event.events & NOTE_FORK) {
					kqchanProcLog.error() << *this << ": read NOTE_FORK event and user has requested NOTE_TRACK, but no new kqchan was associated with event" << kqchanProcLog.endLog;
					reply->fflags |= NOTE_TRACKERR;
				}
			} else if (event.newKqchan) {
				kqchanProcLog.info() << *this << ": event contains new kqchan, but user has not requested NOTE_TRACK; dropping new kqchan" << kqchanProcLog.endLog;
			}

			break;
		}
	}

	_sendMessage(std::move(msg));

	// now let's send any deferred notifications we might have
	_sendDeferredNotification();
};

void DarlingServer::Kqchan::Process::_notify(uint32_t event, int64_t data) {
	// Each channel has an independent counter, including disabled notes. This
	// preserves XNU's process-wide broadcast without changing signal masks.
	{
		std::unique_lock lock(_mutex);
		if (_flags & NOTE_SIGNAL) {
			if (event != NOTE_SIGNAL || data != (_flags & 0xff)) return;
			if (!_events.empty()) {
				++_events.back().data;
			} else {
				Event signalEvent;
				signalEvent.events = NOTE_SIGNAL;
				signalEvent.data = 1;
				signalEvent.newKqchan = nullptr;
				_events.push_back(std::move(signalEvent));
			}
			if (_socket) _sendNotification();
			return;
		}
		if (event == NOTE_SIGNAL) return;
	}
	Event newEvent;

	kqchanProcLog.debug() << *this << ": notified with {event=" << event << ",data=" << data << "}" << kqchanProcLog.endLog;

	newEvent.data = data;
	newEvent.events = event;
	newEvent.newKqchan = nullptr;

	if (event == NOTE_FORK) {
		// NOTE: we always setup a new kqchan regardless of whether or not the user has currently requested NOTE_TRACK or not,
		//       in case the user does have NOTE_TRACK when reading the event.

		auto listeningProcess = _process.lock();

		if (!listeningProcess) {
			return;
		}

		auto maybeChild = processRegistry().lookupEntryByNSID(data & NOTE_PDATAMASK);

		if (!maybeChild) {
			kqchanProcLog.debug() << *this << ": notified with NOTE_FORK (and wanted NOTE_TRACK), but couldn't find child" << kqchanProcLog.endLog;
		} else {
			auto child = *maybeChild;

			auto newKqchan = std::make_shared<Process>(listeningProcess, data & NOTE_PDATAMASK, _flags);

			child->registerListeningKqchan(newKqchan, true);
			{
				std::unique_lock newLock(newKqchan->_mutex);
				newKqchan->_targetProcess = child;
				newKqchan->_attached = true;
			}

			auto childParent = child->parentProcess();

			newKqchan->_notify(NOTE_CHILD, (childParent ? childParent->nsid() : 0) & NOTE_PDATAMASK);

			newEvent.newKqchan = newKqchan;
		}
	}

	{
		std::unique_lock lock(_mutex);
		_events.push_back(std::move(newEvent));
		if (_socket) {
			_sendNotification();
		}
	}
};

void DarlingServer::Kqchan::Process::_checkForEventsAsync() {
	Thread::kernelAsync([weakSelf = weak_from_this()]() {
		auto self = weakSelf.lock();
		if (!self) {
			return;
		}
		// Serialize readiness with signal publication and read/clear.
		std::unique_lock lock(self->_mutex);
		// if we have more events ready, tell our peer
		if (!self->_events.empty()) {
			self->_sendNotification();
		}
	});
};

std::function<void()> DarlingServer::Kqchan::Process::_checkForEventsAsyncFactory() {
	return [weakSelf = weak_from_this()]() {
		auto self = weakSelf.lock();
		if (!self) {
			return;
		}
		self->_checkForEventsAsync();
	};
};

void DarlingServer::Kqchan::Process::logToStream(Log::Stream& stream) const {
	auto proc = _targetProcess.lock();

	Kqchan::logToStream(stream);

	stream << ":";
	if (proc) {
		stream << *proc;
	} else {
		stream << "<null>";
	}
};
