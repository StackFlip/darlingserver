#include <cassert>
#include <cstdio>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <vector>
struct Message { struct Bits { unsigned msgh_bits; } *ikm_header; };
using ipc_kmsg_t = Message*;
struct Queue {
	bool busy = false, set = false, valid = true;
	unsigned imq_receiver_name = 92;
	Message* imq_messages = nullptr;
};
using ipc_mqueue_t = Queue*;
struct kevent_qos_s { uint64_t data, ext[4]; };
struct dtape_kqchan_mach_port_t {
	struct { Queue* kn_mqueue; unsigned kn_status, kn_flags, kn_sfflags; uint64_t kn_ext[4]; } knote;
	bool waiter_read_semaphore = false;
};
#define KN_VANISHED 1
#define EV_EOF 2
#define MACH_MSGH_BITS_COMPLEX 4
#define MACH_RCV_MSG 8
#define IKM_NULL nullptr
#define imq_is_set(q) ((q)->set)
#define imq_is_valid(q) ((q)->valid)
#define ipc_kmsg_queue_first(x) (*(x))
static bool imq_lock_try(Queue* q) { if(q->busy) return false; return q->busy = true; }
static void imq_unlock(Queue* q) { assert(q->busy); q->busy = false; }
#define knote_fill_kevent(kn, kev, receiver) ((kev)->data = (receiver))
struct Header { int code, number; };
struct dserver_kqchan_reply_mach_port_read_t { Header header; kevent_qos_s kev; };
struct dserver_kqchan_reply_mach_port_modify_t { Header header; };
enum dserver_kqchan_msgnum_t { dserver_kqchan_msgnum_mach_port_read, dserver_kqchan_msgnum_mach_port_modify, dserver_kqchan_msgnum_mach_port_read_stack };
#include "kqtry.inc"
namespace DarlingServer {
struct Thread {};
struct Kqchan {
	struct MachPort {
		struct MachPortState;
		std::vector<int> replies;
		void _sendRaw(const void* bytes, size_t) { replies.push_back(static_cast<const Header*>(bytes)->number); }
		void _notify() {}
		void _sendDeferredNotification() {}
		static bool _tryDrain(const std::shared_ptr<MachPortState>&);
	};
};
}
#include "drain.inc"
int main() {
	Queue mq{};
	dtape_kqchan_mach_port_t channel{{&mq}};
	dserver_kqchan_reply_mach_port_read_t reply{};
	bool more = true, filled = true;
	assert(dtape_kqchan_mach_port_try_fill(&channel, &reply, &filled, &more) && !filled && !more);
	Message m{};
	Message::Bits header{};
	m.ikm_header = &header;
	mq.imq_messages = &m;
	assert(dtape_kqchan_mach_port_try_fill(&channel, &reply, &filled, &more) && filled && more && reply.kev.data == 92);
	for (int i = 0; i < 3; ++i) {
		mq.busy = i == 0;
		mq.set = i == 1;
		header.msgh_bits = i == 2 ? MACH_MSGH_BITS_COMPLEX : 0;
		more = filled = false;
		assert(!dtape_kqchan_mach_port_try_modify(&channel, 19, 20, 21, &more));
		assert(!dtape_kqchan_mach_port_try_fill(&channel, &reply, &filled, &more));
		assert(!more && !filled && !channel.knote.kn_ext[0] && mq.busy == (i == 0));
	}
	header.msgh_bits = 0;
	assert(dtape_kqchan_mach_port_try_modify(&channel, 19, 20, MACH_RCV_MSG, &more) && more);
	assert(channel.knote.kn_ext[0] == 19 && !mq.busy);
	assert(!dtape_kqchan_mach_port_try_fill(&channel, &reply, &filled, &more) && !mq.busy);
	using Port = DarlingServer::Kqchan::MachPort;
	using State = Port::MachPortState;
	using Kind = State::Op::Kind;
	auto state = std::make_shared<State>();
	auto port = std::make_shared<Port>();
	state->dtapeKqchan = &channel;
	state->draining = true;
	state->queue.push_back({Kind::Modify, port, {}, 0, 0, MACH_RCV_MSG});
	state->queue.push_back({Kind::Read, port});
	state->queue.push_back({Kind::Destroy});
	mq.busy = true;
	assert(!Port::_tryDrain(state) && state->draining && state->queue.size() == 3);
	mq.busy = false;
	assert(!Port::_tryDrain(state) && state->draining && state->queue.front().kind == Kind::Read);
	assert(port->replies == std::vector<int>{dserver_kqchan_msgnum_mach_port_modify});
	mq.imq_messages = nullptr;
	assert(!Port::_tryDrain(state) && state->draining && state->queue.front().kind == Kind::Destroy);
	assert(port->replies.size() == 2 && port->replies.back() == dserver_kqchan_msgnum_mach_port_read);
	state->queue.clear();
	assert(Port::_tryDrain(state) && !state->draining);
	std::puts("PASS direct Mach readiness and modify, clean contention, complex and set fallback");
}
