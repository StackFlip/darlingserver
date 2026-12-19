#include <darlingserver/message.hpp>
#include <darlingserver/rpc-profile.hpp>
#include <cassert>
#include <unistd.h>

using namespace DarlingServer;
int main() {
	RpcProfile call;
	call.decoded(100, 110);
	call.publish(125);
	call.start(150);
	auto done = call.finish(200);
	assert(done == 200);
	assert(RpcProfile::stages[0].ns == 10);
	assert(RpcProfile::stages[1].ns == 15);
	assert(RpcProfile::stages[2].ns == 25);
	assert(RpcProfile::stages[3].ns == 50);

	int pair[2];
	assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
	int sent = 0;
	MessageQueue queue;
	Message reply(16, 0, [&] { ++sent; });
	reply.profileReply(done);
	queue.push(std::move(reply));
	assert(!sent && !RpcProfile::stages[4].count);
	assert(queue.sendMany(pair[0]));
	assert(sent == 1 && RpcProfile::stages[4].count == 1);
	Message direct;
	direct.profileReply(done);
	assert(queue.trySendDirect(pair[0], direct));
	assert(RpcProfile::stages[4].count == 2);
	close(pair[0]);
	close(pair[1]);

	RpcProfile early;
	early.decoded(200, 205);
	early.start(215);
	early.publish(220);
	assert(RpcProfile::stages[1].count == 2 && RpcProfile::stages[2].count == 2);
	assert(RpcProfile::stages[2].ns == 25);
}
