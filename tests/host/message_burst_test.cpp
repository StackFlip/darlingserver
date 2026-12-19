// One edge per burst. No sender remains to rescue a missed local continuation.
#include <darlingserver/message.hpp>
#include <cassert>
#include <cstring>
#include <sys/epoll.h>
#include <unistd.h>

int main() {
	int sockets[2];
	assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, sockets) == 0);
	int epoll = epoll_create1(EPOLL_CLOEXEC);
	epoll_event event{};
	event.events = EPOLLIN | EPOLLET;
	assert(epoll_ctl(epoll, EPOLL_CTL_ADD, sockets[0], &event) == 0);
	DarlingServer::MessageQueue inbox;
	std::vector<DarlingServer::Message> batch;
	for (int count : {97, 64, 1, 33}) {
		for (int i = 0; i < count; ++i)
			assert(send(sockets[1], &i, sizeof(i), 0) == sizeof(i));
		assert(epoll_wait(epoll, &event, 1, 1000) == 1);
		int next = 0, publications = 0;
		bool ready;
		do {
			ready = inbox.receiveMany(sockets[0], 32);
			inbox.drainTo(batch);
			assert(batch.size() <= 32);
			if (!batch.empty()) ++publications;
			for (auto& message : batch) {
				assert(message.data().size() == sizeof(next));
				assert(!memcmp(&next, message.data().data(), sizeof(next)));
				++next;
			}
			inbox.recycleMessages(batch);
			assert(epoll_wait(epoll, &event, 1, 0) == 0);
			assert(ready || next == count);
		} while (ready);
		assert(publications == (count + 31) / 32);
	}
	close(epoll);
	close(sockets[0]);
	close(sockets[1]);
}
