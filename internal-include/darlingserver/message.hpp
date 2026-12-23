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

#ifndef _DARLINGSERVER_MESSAGE_HPP_
#define _DARLINGSERVER_MESSAGE_HPP_

#include <sys/socket.h>
#include <sys/un.h>
#include <vector>
#include <cstdint>
#include <cstring>
#include <deque>
#include <mutex>
#include <optional>
#include <functional>
#include <atomic>

namespace DarlingServer {
	class Address {
	private:
		struct sockaddr_un _address;
		size_t _size;

	public:
		Address();
		Address(const struct sockaddr_un& rawAddress, size_t addressSize = sizeof(struct sockaddr_un));

		struct sockaddr_un& raw();
		const struct sockaddr_un& raw() const;

		// an all-zero `sun_path`: sending to it fails, so the send path drops the address (see `MessageQueue::sendMany`)
		bool isEmpty() const;

		size_t rawSize() const;
		void setRawSize(size_t newRawSize);

		bool operator==(const Address& other) const noexcept {
			return _size == other._size &&
			       (_size == 0 || std::memcmp(&_address, &other._address, _size) == 0);
		}
		bool operator!=(const Address& other) const noexcept {
			return !(*this == other);
		}
	};

	/**
	 * A C++ wrapper for local (Unix) SOCK_DGRAM/SOCK_SEQPACKET socket messages, with support for file descriptors (SCM_RIGHTS) and credentials (SCM_CREDENTIALS).
	 */
	class Message {
	private:
		struct msghdr _header;
		struct iovec _dataDescriptor;
		std::vector<uint8_t> _buffer;
		alignas(struct cmsghdr) uint8_t _inlineControl[64];
		bool _controlInline = false;
		bool _isRecvUnfilled = false;
		struct cmsghdr* _controlHeader = nullptr;
		Address _socketAddress;
		std::function<void()> _sendNotificationCallback = nullptr;
		std::function<void(int)> _sendFailureCallback = nullptr;

		struct RecvInitTag {};
		Message(RecvInitTag, size_t bufferSpace, size_t descriptorSpace);

		void _initWithOther(Message&&);
		void _cleanupSelf();

		struct cmsghdr* _credentialsHeader();
		const struct cmsghdr* _credentialsHeader() const;
		struct cmsghdr* _descriptorHeader();
		const struct cmsghdr* _descriptorHeader() const;
		size_t _descriptorSpace() const;

		void _ensureCredentialsHeader();
		void _ensureDescriptorHeader(size_t descriptorSpace);

	public:
		/**
		 * Default-initializes a Message.
		 *
		 * By default, the data buffer holds 256 bytes and the control data buffer has space for 4 descriptors.
		 *
		 * If this Message is being used to receive a message from a socket, you must preallocate
		 * the buffers for the recvmsg/recvmmsg call. The buffers are already preallocated to the
		 * sizes specified by in this constructor, however, if you wish to grow the data buffer,
		 * you can call pushData() with a null buffer pointer and a non-zero size. If you wish to
		 * grow the control data buffer, you can call pushDescriptor() with a descriptor value of `-1`.
		 */
		Message(size_t bufferSpace = 256, size_t descriptorSpace = 4, std::function<void()> sendNotificationCallback = nullptr);
		~Message();

		static Message createRecvBuffer(size_t bufferSpace, size_t descriptorSpace = 4);
		void resetForRecv(size_t bufferSpace, size_t descriptorSpace = 4);
		uint64_t receivedAt = 0;
		void profileReply(uint64_t done);
		void markRecvFilled() noexcept { _isRecvUnfilled = false; };

		Message(Message&&);
		Message& operator=(Message&&);

		Message(const Message&) = delete;
		Message& operator=(const Message&) = delete;

		struct msghdr& rawHeader();
		const struct msghdr& rawHeader() const;

		std::vector<uint8_t>& data();
		const std::vector<uint8_t>& data() const;

		// a reference: the send path checks `isEmpty()` on it for every message it sends
		const Address& address() const;
		void setAddress(Address address);

		bool copyCredentialsOut(struct ucred& outputCredentials) const;
		void copyCredentialsIn(const struct ucred& inputCredentials);

		pid_t pid() const;
		void setPID(pid_t pid);

		uid_t uid() const;
		void setUID(uid_t uid);

		gid_t gid() const;
		void setGID(gid_t gid);

		std::function<void()> sendNotificationCallback() const;
		void setSendNotificationCallback(std::function<void()> sendNotificationCallback);

		/**
		 * Called with an errno value when the message is dropped instead of sent.
		 */
		std::function<void(int)> sendFailureCallback() const;
		void setSendFailureCallback(std::function<void(int)> sendFailureCallback);

		/**
		 * Returns an array of all the descritors currently owned by this Message.
		 *
		 * Note that the descriptors are still owned by this Message during and after this call.
		 * Callers should NOT close the descriptors they receive in the returned vector.
		 *
		 * See extractDescriptor() for a method that will transfer ownership of a descriptor to the caller.
		 */
		size_t descriptorCount() const;
		std::vector<int> descriptors() const;

		/**
		 * Acquires ownership of the given descriptor.
		 *
		 * Note that callers should NOT close the descriptor after a call to this method.
		 * This Message becomes the owner of the descriptor and will take care of closing it.
		 */
		void pushDescriptor(int descriptor);

		/**
		 * Extracts a single descriptor from this Message, transferring ownership of it to the caller.
		 *
		 * @returns The descriptor that was extracted, or `-1` if it was not found.
		 */
		int extractDescriptor(int descriptor);

		/**
		 * Like extractDescriptor(), but extracts it based on its index in the vector returned by descriptors().
		 */
		int extractDescriptorAtIndex(size_t index);

		/**
		 * Gives up ownership of the descriptors previously held by this Message and acquires ownership
		 * of the descriptors passed in the given vector.
		 *
		 * Note that this method does not return the old descriptors in any way,
		 * so if the caller wishes to know what they were, they must call descriptors() before calling this method.
		 */
		void replaceDescriptors(const std::vector<int>& newDescriptors);
	};

	/**
	 * A thread-safe Message queue with methods for sending and receiving messages.
	 */
	class MessageQueue {
	private:
		std::deque<Message> _messages;
		mutable std::mutex _lock;
		std::function<void()> _messageArrivalNotificationCallback = nullptr;
		std::vector<Message> _recvScratch;
		std::vector<struct mmsghdr> _recvMmsgs;
		std::vector<Message> _recvRecycle;
		size_t _recvBufSize = 256;
		size_t _recvDirty = 0;
		std::atomic<bool> _hasQueued{false};
		// The last sendMany() stopped with messages left because the kernel was out of memory (ENOBUFS, ENOMEM).
		bool _outOfMemory = false;

	public:
		void setMessageArrivalNotificationCallback(std::function<void()> messageArrivalNotificationCallback);
		void setRecvBufferSize(size_t bufferSize) noexcept { _recvBufSize = bufferSize; };
		void recycleMessages(std::vector<Message>& batch);

		void push(Message&& message);
		std::optional<Message> pop();
		void drainTo(std::vector<Message>& out);

		bool hasQueuedFast() const { return _hasQueued.load(std::memory_order_acquire); };
		/**
		 * Whether a message that failed to send with @p error has to wait in the queue: its destination is full
		 * (EAGAIN) or the kernel is short of memory (ENOBUFS, ENOMEM). Throws when our own socket is unusable.
		 * Any other error belongs to the destination, and the message is dropped.
		 */
		static bool waitsAfter(int error);
		bool trySendDirect(int socket, Message& message);
		/**
		 * Sends queued messages from the head until the queue is empty or the socket refuses one. Returns false when
		 * it stopped with messages left. After EAGAIN the owner waits for the socket to become writable; after ENOBUFS
		 * or ENOMEM it must retry on a timer, see retryTimeoutMs().
		 */
		bool sendMany(int socket);
		/**
		 * Messages dropped for good since the server started (process-wide, across all queues), for the state dump.
		 */
		static uint64_t outgoingDropCount();
		static uint64_t incomingDropCount();

		/**
		 * How soon the owner has to call sendMany() again: a few milliseconds when the last call stopped on ENOBUFS or
		 * ENOMEM, otherwise -1 (no limit). Nothing promises that the socket becomes writable again after those errors,
		 * and a client waits for its reply with no time limit.
		 */
		int retryTimeoutMs() const;
		// True means the budget expired before EAGAIN. Continue without waiting for another edge.
		bool receiveMany(int socket, size_t budget = SIZE_MAX);

		bool empty() const;
	};
};

#endif // _DARLINGSERVER_MESSAGE_HPP_
