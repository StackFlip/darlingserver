// Run the listener's admission, publication and epoll timeout code with
// native sockets. Delay registration until the original edge is exhausted.
#include <darlingserver/message.hpp>
#include <darlingserver/registration.hpp>
#include <darlingserver/rpc-profile.hpp>
#include <cassert>
#include <future>
#include <utility>
#include <sys/epoll.h>
#include <unistd.h>

namespace DarlingServer {
static std::promise<void> release;
static bool stale;
static size_t monitors, retired;
static std::atomic<int> profileEventFD{-1};
struct Process {
	bool _dead = false;
	bool registrationAlive() { return !stale; }
	void notifyDead() { ++retired; }
};
struct Registry {
	bool known = false;
	bool registerEntry(std::shared_ptr<Process>) { return !std::exchange(known, true); }
};
static Registry registry;
static auto& processRegistry() { return registry; }
struct Call {
	RpcProfile profile;
	int sequence;
	int thread() const { return sequence; }
	static bool callStatsEnabled() { return true; }
	static std::shared_ptr<Call> callFromMessage(Message&& msg, ProcessRegistrations& queue, bool replay) {
		assert(msg.pid() == getpid() && msg.receivedAt);
		if (!registry.known) {
			assert(!replay);
			queue.begin(std::move(msg), [](Message&) {
				release.get_future().wait();
				return std::make_shared<Process>();
			});
			return {};
		}
		auto call = std::make_shared<Call>();
		call->sequence = msg.data().front();
		call->profile.decoded(msg.receivedAt, RpcProfile::now());
		return call;
	}
};
static struct Log {
	int endLog;
	Log& error() { return *this; }
	template<class T> Log& operator<<(const T&) { return *this; }
} serverLog;
static uint64_t unroutableDropped = 0;
struct Listener {
	int _listenerSocket, _epollFD;
	MessageQueue _inbox;
	std::atomic<bool> _stateDumpRequested{false};
	void _dumpState() { assert(false); }
	bool _canRead = false;
	using WorkItem = int;
	struct Queue {
		std::vector<size_t> sizes;
		int next = 0;
		void pushMany(std::vector<int>& batch) {
			if (!batch.empty()) sizes.push_back(batch.size());
			for (auto i : batch) assert(i == next++);
			batch.clear();
		}
	} _workQueue;
	void monitorProcess(std::shared_ptr<Process>) { ++monitors; }
	void run(bool cold) {
		bool released = false;
		int edges = 0, rounds = 0;
#include "listener.inc"
			assert(++rounds < 20);
			if (cold && !_canRead && edges && !released) {
				assert(_workQueue.next == 0);
				release.set_value();
				released = true;
			}
			if (!_canRead && !ready && registrations.empty() && edges) break;
			epoll_event events[64];
			const int sendRetryMs = -1;
#include "wait.inc"
			assert(ret >= 0);
			for (int i = 0; i < ret; ++i) {
				if (events[i].data.ptr == this) {
					_canRead = true;
					++edges;
				} else {
					assert(events[i].data.ptr == &registrations);
					registrationReady = true;
				}
			}
		}
		assert(edges == 1);
	}
};
}

int main() {
	using namespace DarlingServer;
	alarm(10);
	for (int mode = 0; mode < 3; ++mode) {
		release = {};
		stale = mode == 2;
		registry.known = mode == 0;
		monitors = retired = 0;
		int pair[2], one = 1;
		assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, pair) == 0);
		assert(setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)) == 0);
		Listener listener{pair[0], epoll_create1(EPOLL_CLOEXEC)};
		epoll_event event{};
		event.events = EPOLLIN | EPOLLET;
		event.data.ptr = &listener;
		assert(epoll_ctl(listener._epollFD, EPOLL_CTL_ADD, pair[0], &event) == 0);
		for (unsigned char i = 0; i < 97; ++i) assert(send(pair[1], &i, 1, 0) == 1);
		listener.run(mode != 0);
		assert(monitors == (mode == 1) && retired == stale);
		if (stale) assert(listener._workQueue.sizes.empty());
		else assert((listener._workQueue.sizes == std::vector<size_t>{32, 32, 32, 1}));
		close(pair[0]);
		close(pair[1]);
		close(listener._epollFD);
	}
}
