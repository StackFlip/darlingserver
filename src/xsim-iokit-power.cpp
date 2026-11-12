/* darlingserver's end of the Linux host power bridge (native/iokit_power_bridge.c).
 *
 * XSIM_IOKIT_POWER_BRIDGE names the bridge's SOCK_SEQPACKET socket. A static
 * initializer reads it and removes it from the environment before main()
 * clones launchd, so no Darling process inherits it. When it is unset, the
 * bridge is unreachable, or its HELLO reports no inhibitor, nothing is
 * published and host_get_io_master keeps answering a null port.
 *
 * Bridge records are processed in arrival order by one kernel microthread at
 * a time; kernel code answers through dtape_iokit_power_bridge_send.
 */
#include <darlingserver/server.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/logging.hpp>
#include <darlingserver/utility.hpp>
#include <darlingserver/duct-tape.h>
#include <iokit_power_bridge.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace {

DarlingServer::Log powerLog("iokit-power");

std::string bridgePath = [] {
	const char* value = getenv(XSIM_IOKIT_POWER_ENV);
	std::string path = value ? value : "";
	unsetenv(XSIM_IOKIT_POWER_ENV);
	return path;
}();

std::mutex sendLock;
int bridgeFD = -1;

std::mutex queueLock;
std::deque<xsim_iokit_power_record> queue;
bool draining = false;

void drain() {
	while (true) {
		xsim_iokit_power_record record;
		{
			std::unique_lock lock(queueLock);
			if (queue.empty()) {
				draining = false;
				return;
			}
			record = queue.front();
			queue.pop_front();
		}
		dtape_iokit_power_event(record.type, record.flags, record.status, record.sequence, record.value);
	}
}

void enqueue(const xsim_iokit_power_record& record) {
	bool start = false;
	{
		std::unique_lock lock(queueLock);
		queue.push_back(record);
		if (!draining) {
			draining = true;
			start = true;
		}
	}
	if (start) {
		DarlingServer::Thread::kernelAsync(drain);
	}
}

void onBridgeEvent(std::shared_ptr<DarlingServer::Monitor> monitor, DarlingServer::Monitor::Event events) {
	bool closed = false;
	while (true) {
		xsim_iokit_power_record record;
		ssize_t length = recv(monitor->fd()->fd(), &record, sizeof(record), MSG_DONTWAIT);
		if (length == sizeof(record) && record.magic == XSIM_IOKIT_POWER_MAGIC && record.version == XSIM_IOKIT_POWER_VERSION) {
			enqueue(record);
			continue;
		}
		if (length < 0 && errno == EINTR) {
			continue;
		}
		if (length < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			break;
		}
		powerLog.warning() << "IOKit power bridge: closing after recv " << length << " (errno " << (length < 0 ? errno : 0) << ")" << powerLog.endLog;
		closed = true;
		break;
	}
	if (closed || static_cast<uint64_t>(events & DarlingServer::Monitor::Event::HangUp) != 0) {
		{
			std::unique_lock lock(sendLock);
			bridgeFD = -1;
		}
		DarlingServer::Server::sharedInstance().removeMonitor(monitor);
		enqueue(xsim_iokit_power_record{XSIM_IOKIT_POWER_MAGIC, XSIM_IOKIT_POWER_VERSION, XSIM_IOKIT_POWER_DISCONNECTED, 0, -ECONNRESET, 0, 0});
	}
}

}

extern "C" void dtape_iokit_power_bridge_send(uint16_t type, uint64_t sequence, uint64_t value) {
	xsim_iokit_power_record record{XSIM_IOKIT_POWER_MAGIC, XSIM_IOKIT_POWER_VERSION, type, 0, 0, sequence, value};
	std::unique_lock lock(sendLock);
	if (bridgeFD < 0) {
		powerLog.warning() << "IOKit power bridge: record " << type << " not sent; bridge closed" << powerLog.endLog;
		return;
	}
	if (send(bridgeFD, &record, sizeof(record), MSG_NOSIGNAL | MSG_DONTWAIT) != sizeof(record)) {
		powerLog.warning() << "IOKit power bridge: send of record " << type << " failed: " << strerror(errno) << powerLog.endLog;
	}
}

void DarlingServer::xsimIOKitPowerStart() {
	if (bridgePath.empty()) {
		powerLog.info() << XSIM_IOKIT_POWER_ENV " is unset; no IOKit main port is published" << powerLog.endLog;
		return;
	}
	sockaddr_un address{};
	address.sun_family = AF_UNIX;
	if (bridgePath.size() >= sizeof(address.sun_path)) {
		powerLog.warning() << "IOKit power bridge path is too long; nothing published" << powerLog.endLog;
		return;
	}
	memcpy(address.sun_path, bridgePath.c_str(), bridgePath.size() + 1);

	int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0 || connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
		powerLog.warning() << "IOKit power bridge " << bridgePath << " unreachable: " << strerror(errno) << "; nothing published" << powerLog.endLog;
		if (fd >= 0) {
			close(fd);
		}
		return;
	}
	pollfd waiter{fd, POLLIN, 0};
	xsim_iokit_power_record hello{};
	ssize_t length = poll(&waiter, 1, 5000) == 1 ? recv(fd, &hello, sizeof(hello), 0) : -1;
	if (length != sizeof(hello) || hello.magic != XSIM_IOKIT_POWER_MAGIC || hello.version != XSIM_IOKIT_POWER_VERSION
	    || hello.type != XSIM_IOKIT_POWER_HELLO) {
		powerLog.warning() << "IOKit power bridge sent no valid HELLO (" << length << " bytes); nothing published" << powerLog.endLog;
		close(fd);
		return;
	}
	if (hello.status != 0) {
		powerLog.warning() << "IOKit power bridge holds no logind inhibitor (" << hello.status << "); nothing published" << powerLog.endLog;
		close(fd);
		return;
	}

	Thread::kernelSync([&]() {
		dtape_iokit_power_publish(hello.value, hello.flags);
	});
	fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
	{
		std::unique_lock lock(sendLock);
		bridgeFD = fd;
	}
	Server::sharedInstance().addMonitor(std::make_shared<Monitor>(std::make_shared<FD>(fd),
		Monitor::Event::Readable | Monitor::Event::HangUp, false, false, onBridgeEvent));
	powerLog.info() << "IOKit power bridge " << bridgePath << " connected; InhibitDelayMaxUSec " << hello.value
		<< ", flags " << hello.flags << powerLog.endLog;
}
