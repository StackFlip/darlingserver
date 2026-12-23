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

#ifndef _DARLINGSERVER_CALL_HPP_
#define _DARLINGSERVER_CALL_HPP_

#include <darlingserver/rpc.h>
#include <darlingserver/rpc.internal.h>

#include <darlingserver/message.hpp>
#include <darlingserver/registration.hpp>
#include <darlingserver/rpc-profile.hpp>
#include <darlingserver/registry.hpp>
#include <darlingserver/logging.hpp>
#include <darlingserver/saved_reply_ring.hpp>

#include <memory>
#include <chrono>

#include <unistd.h>

struct dtape_task;

namespace DarlingServer {
	class RpcRingLane;
	class CallWithReply;

	struct InlineMachMsgState {
		static constexpr uint32_t kMagic = 0x58534D49U;
		static constexpr size_t kMaxBytes = 2048U;
		bool active = false;
		bool sendValid = false;
		bool recvActive = false;
		uintptr_t sendBase = 0;
		uint16_t sendLen = 0;
		uintptr_t recvBase = 0;
		uint16_t recvCap = 0;
		uint16_t recvWrittenEnd = 0;
		uint8_t sendBuf[kMaxBytes];
		uint8_t recvBuf[kMaxBytes];
	};

	class Call {
	public:
		enum class Number: unsigned int {
			Invalid = dserver_callnum_invalid,
			DSERVER_ENUM_VALUES
		};

		static inline const char* callNumberToString(Number number) {
			return dserver_callnum_to_string(static_cast<dserver_callnum_t>(number));
		};

	protected:
		std::weak_ptr<Thread> _thread;
		std::shared_ptr<dtape_task> retainCallingTask() const;
        std::weak_ptr<Process> _filesystemCaller;
        bool _filesystemShape = false;
        std::weak_ptr<Process> _authenticatedProcess;
        bool _descriptorShapeValid = false;
        bool _requestShapeValid = false;
		bool _transparentInterrupt = false;
		Address _replyAddress;
		dserver_rpc_callhdr_t _header;
        const std::chrono::steady_clock::time_point _diagnosticCreated = std::chrono::steady_clock::now();

		static DarlingServer::Log rpcReplyLog;

		static void sendReply(Message&& reply);
		static void sendReplyRaw(const Address& address, const void* data, size_t size);
		void sendInlineMachReply(const std::shared_ptr<Call>& self, InlineMachMsgState& state, int resultCode);
		uint32_t _rpcRingOffer = 0;
		std::shared_ptr<RpcRingLane> _rpcRingReply;

		// under the target's code signing policy, whether `tracer` may trace `target`; 0, EPERM or EBUSY
		int _mediateAttach(std::shared_ptr<Process> target, std::shared_ptr<Process> tracer);

		// under the target's code signing policy, whether the caller may change how `target` is traced; 0 or EPERM
		int _mediateTracing(std::shared_ptr<Process> target);

	public:
		Call(std::shared_ptr<Thread> thread, Address replyAddress, dserver_rpc_callhdr_t* callHeader);
		virtual ~Call();

		static std::shared_ptr<Call> callFromMessage(Message&& requestMessage, ProcessRegistrations& registrations, bool replay = false);
		RpcProfile profile;
		static bool callStatsEnabled();
		static void dumpStats();
		static void recordCallExecStats(uint32_t callnum, uint64_t execNs, bool isInline, bool isKernel, bool isResume, int32_t linuxPid, int32_t darwinPid);
		static void recordInlineMachEligible();
		static void recordInlineMachSendHit();
		static void recordInlineMachRecvHit();
		static void recordInlineMachRecvFlush();
		static bool submitRingRequest(const std::shared_ptr<Thread>& thread,
			const std::shared_ptr<RpcRingLane>& lane, dserver_rpc_callhdr_t header);
		const std::shared_ptr<RpcRingLane>& rpcRingReply() const { return _rpcRingReply; }

		virtual Number number() const = 0;
        // Diagnostic-only immutable metadata: never participates in call routing.
        auto diagnosticCreated() const { return _diagnosticCreated; }
        const dserver_rpc_callhdr_t& diagnosticHeader() const { return _header; }
		std::shared_ptr<Thread> thread() const;

		virtual void processCall() = 0;

		void markArmingRefused() { _thread.reset(); }
		virtual void sendBasicReply(int resultCode);
		// FIXME: this should actually be in a "BSD" subclass with BSD traps inheriting from it
		virtual void sendBSDReply(int resultCode, uint32_t returnValue);

		virtual InlineMachMsgState* inlineMachState() noexcept { return nullptr; };

		virtual bool isXNUTrap() const;
		virtual bool isBSDTrap() const;

		DSERVER_CLASS_DECLS;
		static bool tryProcessCallInline(Thread* thread, Call* call);
		static bool processSandbox(Sandbox& call, bool tryOnly);
	};

	DSERVER_CLASS_DEFS;
};

#endif // _DARLINGSERVER_CALL_HPP_
