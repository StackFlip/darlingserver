// Copyright (C) 2026 Lubos Dolezel
//
// A managed call that the thread cannot take, because another call is already pending on it, is refused
// with -EAGAIN so that the guest can retry. The refusal must not unwind out of callFromMessage() into the
// server's top-level guard, which ends the server and every process of the container with it.
// Body of Call::callFromMessage is the real one (extracted from src/call.cpp); the types are stand-ins.
#include "call_stubs.hpp"
#ifdef CALL_BATCH_INC
#include <darlingserver/port-batch.h>
struct xsim_vm_fast_reply_t {
	uint32_t number;
	int32_t code;
};
class MachPortDeallocateBatch final : public DarlingServer::Call {
public:
	MachPortDeallocateBatch(std::shared_ptr<DarlingServer::Thread>,
			DarlingServer::Address, dserver_rpc_callhdr_t*,
			const void*, size_t) {}
};
#include CALL_BATCH_INC
#endif
#include CALL_FROM_MESSAGE_INC

using namespace DarlingServer;
static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static Message msg(uint32_t number, pid_t kernelPid, pid_t nspid, pid_t tid) {
	Message m;
	m.bytes.resize(64);
	auto h = reinterpret_cast<dserver_rpc_callhdr_t*>(m.bytes.data());
	h->number = number; h->pid = nspid; h->tid = tid;
	m.kernelPid = kernelPid; m.addr = "sender";
	return m;
}

int main(int, char**) {
	auto a = std::make_shared<Process>(500, 100, Process::Architecture::x86_64, -1);
	procs.m[100] = a;
	auto ta = std::make_shared<Thread>(a, 101, nullptr);
	threads.m[101] = ta;

	std::shared_ptr<Call> result;
	bool threw = false;

	try { result = Call::callFromMessage(msg(dserver_callnum_dummy, 500, 100, 101)); } catch (const std::exception&) { threw = true; }
	CHECK(!threw && result != nullptr && ta->_pendingCall == result, "a call the thread can take is queued on it");
	CHECK(!Call::armingRefused, "and is not marked as refused");

	ta->rejectPendingCall = true;
	ta->_pendingCall = nullptr;
	result = nullptr;
	try { result = Call::callFromMessage(msg(dserver_callnum_dummy, 500, 100, 101)); } catch (const std::exception&) { threw = true; }
	CHECK(!(threw), "a call the thread refuses does not throw out of callFromMessage");
	CHECK(result == nullptr, "and produces no call to run");
	CHECK(Call::armingRefused, "the call is marked as one that never entered a thread slot");
	CHECK(Call::basicReply == -EAGAIN, "and is answered with -EAGAIN");
	CHECK(ta->_pendingCall == nullptr, "the thread's own slots are untouched");

#ifdef CALL_BATCH_INC
	auto batchMsg = [&](pid_t kernelPid, pid_t nspid, pid_t tid) {
		Message m;
		xsim_port_batch_t batch{};
		batch.count = 1;
		batch.names[0] = 7;
		const size_t payloadSize = xsim_port_batch_size(batch.count);
		m.bytes.resize(sizeof(dserver_rpc_callhdr_t) + payloadSize);
		auto h = reinterpret_cast<dserver_rpc_callhdr_t*>(m.bytes.data());
		h->number = XSIM_DSERVER_CALLNUM_MACH_PORT_DEALLOCATE_BATCH;
		h->pid = nspid;
		h->tid = tid;
		std::memcpy(m.bytes.data() + sizeof(*h), &batch, payloadSize);
		m.kernelPid = kernelPid;
		m.addr = "sender";
		return m;
	};

	ta->rejectPendingCall = false;
	ta->_pendingCall = nullptr;
	Call::armingRefused = false;
	Server::rawReplyCount = 0;
	Server::rawReplyNumber = 0;
	Server::rawReplyCode = 0;
	threw = false;
	try { result = Call::callFromMessage(batchMsg(500, 100, 101)); } catch (const std::exception&) { threw = true; }
	CHECK(!threw && result != nullptr && ta->_pendingCall == result, "an uncontended batch deallocate call is queued on its thread");
	CHECK(!Call::armingRefused && Server::rawReplyCount == 0, "and produces no immediate refusal reply");

	ta->rejectPendingCall = true;
	ta->_pendingCall = nullptr;
	result = nullptr;
	threw = false;
	try { result = Call::callFromMessage(batchMsg(500, 100, 101)); } catch (const std::exception&) { threw = true; }
	CHECK(!threw, "a refused batch deallocate call does not throw out of callFromMessage");
	CHECK(result == nullptr, "and produces no batch call to run");
	CHECK(Call::armingRefused, "the refused batch call is marked as one that never entered a thread slot");
	CHECK(Server::rawReplyCount == 1 && Server::rawReplyNumber == XSIM_DSERVER_CALLNUM_MACH_PORT_DEALLOCATE_BATCH && Server::rawReplyCode == -EAGAIN, "and receives a fast -EAGAIN reply");
	CHECK(ta->_pendingCall == nullptr, "the thread's slots remain untouched after batch refusal");
#endif

	std::printf("%s (%d failures)\n", fails ? "FAILED" : "OK", fails);
	return fails != 0;
}
