#include "call_stubs.hpp"
#include <darlingserver/registration.hpp>
#include <cassert>
#include <future>
#include <poll.h>
#include CALL_FROM_MESSAGE_INC

using namespace DarlingServer;

static Message request(int pid, int sequence) {
	Message msg(64, 0);
	msg.kernelPid = pid;
	msg.addr = std::to_string(sequence);
	auto header = reinterpret_cast<dserver_rpc_callhdr_t*>(msg.data().data());
	header->number = dserver_callnum_dummy;
	header->pid = pid - 400;
	header->tid = pid;
	return msg;
}

int main() {
	ProcessRegistrations pending;
	auto main = std::this_thread::get_id();
	std::promise<void> started, proceed;
	auto release = proceed.get_future().share();
	Process::beforeCreate = [&] {
		assert(std::this_thread::get_id() != main);
		started.set_value();
		release.wait();
	};
	auto first = request(501, 0);
	assert(!Call::callFromMessage(std::move(first), pending));
	started.get_future().wait();
	for (int i = 1; i <= 70; ++i) {
		auto msg = request(501, i);
		assert(pending.hold(msg));
	}
	auto warm = request(502, 0);
	assert(!pending.hold(warm));
	assert(procs.m.empty() && threads.m.empty());
	// Another cold sender cannot overtake its potential parent.
	auto conflict = request(503, 0);
	reinterpret_cast<dserver_rpc_callhdr_t*>(conflict.data().data())->pid = 101;
	assert(!Call::callFromMessage(std::move(conflict), pending));
	proceed.set_value();
	pollfd event{pending.fd(), POLLIN, 0};
	assert(poll(&event, 1, 3000) == 1);
	auto job = pending.complete();
	assert(job->process && job->process->id() == 501);
	assert(job->first.addr == "0" && job->waiting.size() == 70);
	Process::beforeCreate = {};
	procs.m[101] = job->process;
	pending.published();
	assert(Call::callFromMessage(std::move(job->first), pending, true));
	for (int i = 1; i <= 70; ++i) {
		assert(Call::callFromMessage(std::move(job->waiting.front()), pending));
		job->waiting.pop_front();
		assert(threads.m.at(501)->address == std::to_string(i));
	}
	assert(poll(&event, 1, 3000) == 1);
	assert(pending.complete()->error);
	pending.published();
	assert(!pending.hold(warm));
	Process::failConstruction = true;
	assert(!Call::callFromMessage(std::move(warm), pending));
	assert(poll(&event, 1, 3000) == 1);
	job = pending.complete();
	assert(job->error && !job->process);
	Process::failConstruction = false;
	assert(!Call::callFromMessage(request(502, 1), pending));
	assert(poll(&event, 1, 3000) == 1);
	assert(pending.complete()->process);
	assert(poll(&event, 1, 0) == 0);
}
