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

#include <darlingserver/logging.hpp>
#include <darlingserver/message.hpp>
#include <darlingserver/rpc-profile.hpp>
#include <unistd.h>
#include <cstdlib>
#include <stdexcept>
#include <new>
#include <mutex>
#include <system_error>
#include <thread>
#include <chrono>

static DarlingServer::Log messageLog("message");

// First used after main's clone and permanent credential drop. The serving
// parent never changes credentials or forks again; the clone child execs mldr.
static const struct ucred& serverCredentials() {
    static const struct ucred credentials = {getpid(), getuid(), getgid()};
    return credentials;
}

DarlingServer::Address::Address() {
	_address.sun_family = AF_UNIX;
	memset(_address.sun_path, 0, sizeof(_address.sun_path));
	_size = sizeof(_address);
};

DarlingServer::Address::Address(const struct sockaddr_un& rawAddress, size_t addressLength) {
	_address = rawAddress;
	_size = addressLength;
};

struct sockaddr_un& DarlingServer::Address::raw() {
	return _address;
};

const struct sockaddr_un& DarlingServer::Address::raw() const {
	return _address;
};

bool DarlingServer::Address::isEmpty() const {
	for (size_t i = 0; i < sizeof(_address.sun_path); ++i) {
		if (_address.sun_path[i] != '\0') {
			return false;
		}
	}
	return true;
};

size_t DarlingServer::Address::rawSize() const {
	return _size;
};

void DarlingServer::Address::setRawSize(size_t newRawSize) {
	_size = newRawSize;
};

DarlingServer::Message::Message(size_t bufferSpace, size_t descriptorSpace, std::function<void()> sendNotificationCallback):
	_sendNotificationCallback(sendNotificationCallback)
{
	size_t controlLen = CMSG_SPACE(sizeof(struct ucred)) + (descriptorSpace > 0 ? CMSG_SPACE(sizeof(int) * descriptorSpace) : 0);
	_controlInline = (controlLen <= sizeof(_inlineControl));
	_controlHeader = _controlInline
		? reinterpret_cast<decltype(_controlHeader)>(_inlineControl)
		: static_cast<decltype(_controlHeader)>(malloc(controlLen));

	if (!_controlHeader) {
		throw std::bad_alloc();
	}

	_controlHeader->cmsg_len = CMSG_LEN(sizeof(struct ucred));
	_controlHeader->cmsg_level = SOL_SOCKET;
	_controlHeader->cmsg_type = SCM_CREDENTIALS;
	const auto& ourCreds = serverCredentials();
	// the cmsg man page says memcpy should be used with CMSG_DATA instead of direct pointer access
	memcpy(CMSG_DATA(_controlHeader), &ourCreds, sizeof(ourCreds));

	if (descriptorSpace > 0) {
		auto fdHeader = reinterpret_cast<decltype(_controlHeader)>(reinterpret_cast<char*>(_controlHeader) + CMSG_SPACE(sizeof(struct ucred)));
		fdHeader->cmsg_len = CMSG_LEN(sizeof(int) * descriptorSpace);
		fdHeader->cmsg_level = SOL_SOCKET;
		fdHeader->cmsg_type = SCM_RIGHTS;
		for (size_t i = 0; i < descriptorSpace; ++i) {
			const int fd = -1;
			memcpy(CMSG_DATA(fdHeader) + (sizeof(int) * i), &fd, sizeof(int));
		}
	}

	_buffer.resize(bufferSpace);

	_header.msg_name = &_socketAddress.raw();
	_header.msg_namelen = _socketAddress.rawSize();
	_header.msg_iov = &_dataDescriptor;
	_header.msg_iovlen = 1;
	_header.msg_control = _controlHeader;
	_header.msg_controllen = controlLen;
	_header.msg_flags = 0;

	_dataDescriptor.iov_base = _buffer.data();
	_dataDescriptor.iov_len = _buffer.size();
};

DarlingServer::Message::Message(RecvInitTag, size_t bufferSpace, size_t descriptorSpace):
	_isRecvUnfilled(true)
{
	size_t controlLen = CMSG_SPACE(sizeof(struct ucred)) + (descriptorSpace > 0 ? CMSG_SPACE(sizeof(int) * descriptorSpace) : 0);
	_controlInline = (controlLen <= sizeof(_inlineControl));
	_controlHeader = _controlInline
		? reinterpret_cast<decltype(_controlHeader)>(_inlineControl)
		: static_cast<decltype(_controlHeader)>(malloc(controlLen));

	if (!_controlHeader) {
		throw std::bad_alloc();
	}

	_buffer.resize(bufferSpace);

	_header.msg_name = &_socketAddress.raw();
	_header.msg_namelen = sizeof(_socketAddress.raw());
	_header.msg_iov = &_dataDescriptor;
	_header.msg_iovlen = 1;
	_header.msg_control = _controlHeader;
	_header.msg_controllen = controlLen;
	_header.msg_flags = 0;

	_dataDescriptor.iov_base = _buffer.data();
	_dataDescriptor.iov_len = bufferSpace;
};

DarlingServer::Message DarlingServer::Message::createRecvBuffer(size_t bufferSpace, size_t descriptorSpace) {
	return Message(RecvInitTag{}, bufferSpace, descriptorSpace);
};

void DarlingServer::Message::resetForRecv(size_t bufferSpace, size_t descriptorSpace) {
	if (!_isRecvUnfilled && _controlHeader && _header.msg_controllen > 0) {
		auto fdHeader = _descriptorHeader();
		if (fdHeader) {
			for (size_t i = 0; i < _descriptorSpace(); ++i) {
				int fd = -1;
				memcpy(&fd, CMSG_DATA(fdHeader) + (sizeof(int) * i), sizeof(int));
				if (fd != -1) {
					close(fd);
				}
			}
		}
	}

	size_t controlLen = CMSG_SPACE(sizeof(struct ucred)) + (descriptorSpace > 0 ? CMSG_SPACE(sizeof(int) * descriptorSpace) : 0);
	if (controlLen <= sizeof(_inlineControl)) {
		if (!_controlInline && _controlHeader) {
			free(_controlHeader);
		}
		_controlInline = true;
		_controlHeader = reinterpret_cast<decltype(_controlHeader)>(_inlineControl);
	} else {
		auto* prev = _controlInline ? nullptr : _controlHeader;
		auto* grown = static_cast<decltype(_controlHeader)>(realloc(prev, controlLen));
		if (!grown) {
			throw std::bad_alloc();
		}
		_controlInline = false;
		_controlHeader = grown;
	}

	_isRecvUnfilled = true;
	receivedAt = 0;
	_sendNotificationCallback = nullptr;
	_sendFailureCallback = nullptr;
	_buffer.resize(bufferSpace);

	_header.msg_name = &_socketAddress.raw();
	_header.msg_namelen = sizeof(_socketAddress.raw());
	_header.msg_iov = &_dataDescriptor;
	_header.msg_iovlen = 1;
	_header.msg_control = _controlHeader;
	_header.msg_controllen = controlLen;
	_header.msg_flags = 0;

	_dataDescriptor.iov_base = _buffer.data();
	_dataDescriptor.iov_len = bufferSpace;
};

void DarlingServer::Message::_initWithOther(Message&& other) {
	receivedAt = other.receivedAt;
	_sendNotificationCallback = std::move(other._sendNotificationCallback);
	other._sendNotificationCallback = nullptr;
	_sendFailureCallback = std::move(other._sendFailureCallback);
	other._sendFailureCallback = nullptr;
	_isRecvUnfilled = other._isRecvUnfilled;
	other._isRecvUnfilled = false;

	_buffer = std::move(other._buffer);
	_socketAddress = std::move(other._socketAddress);
	_header = std::move(other._header);

	if (other._controlHeader) {
		if (other._controlInline) {
			size_t copyLen = _header.msg_controllen;
			if (copyLen > sizeof(_inlineControl)) {
				copyLen = sizeof(_inlineControl);
			}
			if (copyLen > 0) {
				memcpy(_inlineControl, other._inlineControl, copyLen);
			}
			_controlHeader = reinterpret_cast<decltype(_controlHeader)>(_inlineControl);
			_controlInline = true;
		} else {
			_controlHeader = other._controlHeader;
			_controlInline = false;
		}
		other._controlHeader = nullptr;
		other._controlInline = false;
		other._header.msg_control = nullptr;
		other._header.msg_controllen = 0;
	} else {
		_controlHeader = nullptr;
		_controlInline = false;
	}

	_header.msg_name = &_socketAddress.raw();
	_header.msg_control = _controlHeader;
	_header.msg_iov = &_dataDescriptor;

	_dataDescriptor.iov_base = _buffer.data();
	_dataDescriptor.iov_len = _buffer.size();
};

void DarlingServer::Message::_cleanupSelf() {
	if (_controlHeader) {
		if (!_isRecvUnfilled) {
			auto fdHeader = _descriptorHeader();
			if (fdHeader) {
				for (size_t i = 0; i < _descriptorSpace(); ++i) {
					int fd = -1;
					memcpy(&fd, CMSG_DATA(fdHeader) + (sizeof(int) * i), sizeof(int));
					if (fd != -1) {
						close(fd);
					}
				}
			}
		}
		if (!_controlInline) {
			free(_controlHeader);
		}
		_controlHeader = nullptr;
		_controlInline = false;
	}
	_isRecvUnfilled = false;
};

struct cmsghdr* DarlingServer::Message::_credentialsHeader() {
	return const_cast<struct cmsghdr*>(const_cast<const Message*>(this)->_credentialsHeader());
};

const struct cmsghdr* DarlingServer::Message::_credentialsHeader() const {
	const struct cmsghdr* hdr = CMSG_FIRSTHDR(&_header);

	while (hdr) {
		if (hdr->cmsg_level == SOL_SOCKET && hdr->cmsg_type == SCM_CREDENTIALS) {
			return hdr;
		}

		hdr = CMSG_NXTHDR(const_cast<struct msghdr*>(&_header), const_cast<struct cmsghdr*>(hdr));
	}

	return nullptr;
};

struct cmsghdr* DarlingServer::Message::_descriptorHeader() {
	return const_cast<struct cmsghdr*>(const_cast<const Message*>(this)->_descriptorHeader());
};

const struct cmsghdr* DarlingServer::Message::_descriptorHeader() const {
	const struct cmsghdr* hdr = CMSG_FIRSTHDR(&_header);

	while (hdr) {
		if (hdr->cmsg_level == SOL_SOCKET && hdr->cmsg_type == SCM_RIGHTS) {
			return hdr;
		}

		hdr = CMSG_NXTHDR(const_cast<struct msghdr*>(&_header), const_cast<struct cmsghdr*>(hdr));
	}

	return nullptr;
};

size_t DarlingServer::Message::_descriptorSpace() const {
	auto hdr = _descriptorHeader();

	if (!hdr) {
		return 0;
	}

	return (hdr->cmsg_len - (reinterpret_cast<uintptr_t>(CMSG_DATA(hdr)) - reinterpret_cast<uintptr_t>(hdr))) / sizeof(int);
};

DarlingServer::Message::~Message() {
	_cleanupSelf();
};

DarlingServer::Message::Message(Message&& other) {
	_initWithOther(std::move(other));
};

DarlingServer::Message& DarlingServer::Message::operator=(Message&& other) {
	if (this == &other) {
		return *this;
	}
	_cleanupSelf();
	_initWithOther(std::move(other));
	return *this;
};

struct msghdr& DarlingServer::Message::rawHeader() {
	return _header;
};

const struct msghdr& DarlingServer::Message::rawHeader() const {
	return _header;
};

std::vector<uint8_t>& DarlingServer::Message::data() {
	return _buffer;
};

const std::vector<uint8_t>& DarlingServer::Message::data() const {
	return _buffer;
};

const DarlingServer::Address& DarlingServer::Message::address() const {
	return _socketAddress;
};

void DarlingServer::Message::setAddress(Address address) {
	_socketAddress = address;
	_header.msg_namelen = _socketAddress.rawSize();
};

size_t DarlingServer::Message::descriptorCount() const {
	size_t count = 0;
	auto fdHeader = _descriptorHeader();

	if (fdHeader) {
		for (size_t i = 0; i < _descriptorSpace(); ++i) {
			int fd = -1;
			memcpy(&fd, CMSG_DATA(fdHeader) + (sizeof(int) * i), sizeof(int));
			if (fd != -1) {
				++count;
			}
		}
	}

	return count;
};

std::vector<int> DarlingServer::Message::descriptors() const {
	std::vector<int> descriptors;
	auto fdHeader = _descriptorHeader();

	if (fdHeader) {
		for (size_t i = 0; i < _descriptorSpace(); ++i) {
			int fd = -1;
			memcpy(&fd, CMSG_DATA(fdHeader) + (sizeof(int) * i), sizeof(int));
			if (fd != -1) {
				descriptors.push_back(fd);
			}
		}
	}

	return descriptors;
};

void DarlingServer::Message::pushDescriptor(int descriptor) {
	if (auto fdHeader = _descriptorHeader()) {
		for (size_t i = 0; i < _descriptorSpace(); ++i) {
			int fd = -1;
			memcpy(&fd, CMSG_DATA(fdHeader) + (sizeof(int) * i), sizeof(int));
			if (fd != -1) {
				continue;
			}

			memcpy(CMSG_DATA(fdHeader) + (sizeof(int) * i), &descriptor, sizeof(int));
			return;
		}
	}

	auto oldSpace = _descriptorSpace();
	_ensureDescriptorHeader(oldSpace + 1);
	memcpy(CMSG_DATA(_descriptorHeader()) + (sizeof(int) * oldSpace), &descriptor, sizeof(int));
};

int DarlingServer::Message::extractDescriptor(int descriptor) {
	if (auto fdHeader = _descriptorHeader()) {
		for (size_t i = 0; i < _descriptorSpace(); ++i) {
			int fd = -1;
			memcpy(&fd, CMSG_DATA(fdHeader) + (sizeof(int) * i), sizeof(int));
			if (fd != descriptor) {
				continue;
			}

			fd = -1;
			memcpy(CMSG_DATA(fdHeader) + (sizeof(int) * i), &fd, sizeof(int));
			return descriptor;
		}
	}

	return -1;
};

int DarlingServer::Message::extractDescriptorAtIndex(size_t index) {
	if (auto fdHeader = _descriptorHeader()) {
		for (size_t i = 0, presentIndex = 0; i < _descriptorSpace(); ++i) {
			int fd = -1;
			memcpy(&fd, CMSG_DATA(fdHeader) + (sizeof(int) * i), sizeof(int));
			if (fd == -1) {
				continue;
			}

			if (presentIndex++ != index) {
				continue;
			}

			int tmp = -1;
			memcpy(CMSG_DATA(fdHeader) + (sizeof(int) * i), &tmp, sizeof(int));
			return fd;
		}
	}

	return -1;
};

void DarlingServer::Message::replaceDescriptors(const std::vector<int>& newDescriptors) {
	_ensureDescriptorHeader(newDescriptors.size());
	if (!newDescriptors.empty()) {
		memcpy(CMSG_DATA(_descriptorHeader()), newDescriptors.data(), sizeof(int) * newDescriptors.size());
	}
};

bool DarlingServer::Message::copyCredentialsOut(struct ucred& outputCredentials) const {
	auto credHeader = _credentialsHeader();

	if (credHeader) {
		memcpy(&outputCredentials, CMSG_DATA(credHeader), sizeof(outputCredentials));
		return true;
	} else {
		return false;
	}
};

void DarlingServer::Message::copyCredentialsIn(const struct ucred& inputCredentials) {
	_ensureCredentialsHeader();
	memcpy(CMSG_DATA(_credentialsHeader()), &inputCredentials, sizeof(inputCredentials));
};

void DarlingServer::Message::_ensureCredentialsHeader() {
	if (_credentialsHeader()) {
		return;
	}

	auto fdHeader = _descriptorHeader();
	auto descSpace = _descriptorSpace();
	size_t controlLen = CMSG_SPACE(sizeof(struct ucred)) + (descSpace > 0 ? CMSG_SPACE(sizeof(int) * descSpace) : 0);
	auto old = _controlHeader;
	const bool oldInline = _controlInline;
	const bool newInline = (controlLen <= sizeof(_inlineControl));

	if (newInline) {
		if (descSpace > 0 && fdHeader) {
			auto newFdHeader = reinterpret_cast<decltype(_controlHeader)>(reinterpret_cast<char*>(_inlineControl) + CMSG_SPACE(sizeof(struct ucred)));
			memmove(newFdHeader, fdHeader, CMSG_SPACE(sizeof(int) * descSpace));
		}
		if (!oldInline) {
			free(old);
		}
		_controlInline = true;
		_controlHeader = reinterpret_cast<decltype(_controlHeader)>(_inlineControl);
	} else {
		auto tmp = static_cast<decltype(_controlHeader)>(malloc(controlLen));
		if (!tmp) {
			throw std::bad_alloc();
		}
		if (descSpace > 0 && fdHeader) {
			auto newFdHeader = reinterpret_cast<decltype(_controlHeader)>(reinterpret_cast<char*>(tmp) + CMSG_SPACE(sizeof(struct ucred)));
			memcpy(newFdHeader, fdHeader, CMSG_SPACE(sizeof(int) * descSpace));
		}
		if (!oldInline) {
			free(old);
		}
		_controlInline = false;
		_controlHeader = tmp;
	}
	_header.msg_control = _controlHeader;
	_header.msg_controllen = controlLen;

	struct cmsghdr* credHeader = _controlHeader;
	credHeader->cmsg_len = CMSG_LEN(sizeof(struct ucred));
	credHeader->cmsg_level = SOL_SOCKET;
	credHeader->cmsg_type = SCM_CREDENTIALS;

	const auto& creds = serverCredentials();
	memcpy(CMSG_DATA(credHeader), &creds, sizeof(struct ucred));
};

void DarlingServer::Message::_ensureDescriptorHeader(size_t newSpace) {
	if (_descriptorSpace() == newSpace) {
		return;
	}

	auto credHeader = _credentialsHeader();
	auto oldFdHeader = _descriptorHeader();
	size_t oldSpace = _descriptorSpace();
	size_t controlLen = (credHeader ? CMSG_SPACE(sizeof(struct ucred)) : 0) + (newSpace == 0 ? 0 : CMSG_SPACE(sizeof(int) * newSpace));

	if (controlLen == 0) {
		if (!_controlInline) {
			free(_controlHeader);
		}
		_controlInline = false;
		_controlHeader = nullptr;
		_header.msg_control = nullptr;
		_header.msg_controllen = 0;
		return;
	}

	auto old = _controlHeader;
	const bool oldInline = _controlInline;
	const bool newInline = (controlLen <= sizeof(_inlineControl));
	struct cmsghdr* fdHeader = nullptr;

	if (newInline) {
		alignas(struct cmsghdr) uint8_t tmp[sizeof(_inlineControl)] = {0};
		if (credHeader) {
			memcpy(tmp, credHeader, CMSG_SPACE(sizeof(struct ucred)));
		}
		size_t keepCount = (oldSpace < newSpace) ? oldSpace : newSpace;
		if (oldFdHeader && keepCount > 0) {
			auto* dstFd = reinterpret_cast<decltype(_controlHeader)>(reinterpret_cast<char*>(tmp) + (credHeader ? CMSG_SPACE(sizeof(struct ucred)) : 0));
			memcpy(dstFd, oldFdHeader, CMSG_LEN(sizeof(int) * keepCount));
		}
		memcpy(_inlineControl, tmp, controlLen);
		if (!oldInline) {
			free(old);
		}
		_controlInline = true;
		_controlHeader = reinterpret_cast<decltype(_controlHeader)>(_inlineControl);
	} else {
		auto tmp = static_cast<decltype(_controlHeader)>(malloc(controlLen));
		if (!tmp) {
			throw std::bad_alloc();
		}
		if (credHeader) {
			memcpy(tmp, credHeader, CMSG_SPACE(sizeof(struct ucred)));
		}
		size_t keepCount = (oldSpace < newSpace) ? oldSpace : newSpace;
		if (oldFdHeader && keepCount > 0) {
			auto* dstFd = reinterpret_cast<decltype(_controlHeader)>(reinterpret_cast<char*>(tmp) + (credHeader ? CMSG_SPACE(sizeof(struct ucred)) : 0));
			memcpy(dstFd, oldFdHeader, CMSG_LEN(sizeof(int) * keepCount));
		}
		if (!oldInline) {
			free(old);
		}
		_controlInline = false;
		_controlHeader = tmp;
	}

	_header.msg_control = _controlHeader;
	_header.msg_controllen = controlLen;

	if (newSpace > 0) {
		fdHeader = credHeader
			? reinterpret_cast<decltype(_controlHeader)>(reinterpret_cast<char*>(_controlHeader) + CMSG_SPACE(sizeof(struct ucred)))
			: _controlHeader;
		fdHeader->cmsg_len = CMSG_LEN(sizeof(int) * newSpace);
		fdHeader->cmsg_level = SOL_SOCKET;
		fdHeader->cmsg_type = SCM_RIGHTS;

		for (size_t i = oldSpace; i < newSpace; ++i) {
			int fd = -1;
			memcpy(CMSG_DATA(fdHeader) + (sizeof(int) * i), &fd, sizeof(int));
		}
	}
};

pid_t DarlingServer::Message::pid() const {
	struct ucred creds;

	if (copyCredentialsOut(creds)) {
		return creds.pid;
	} else {
		return -1;
	}
};

void DarlingServer::Message::setPID(pid_t pid) {
	_ensureCredentialsHeader();
	struct ucred creds;
	copyCredentialsOut(creds);
	creds.pid = pid;
	copyCredentialsIn(creds);
};

uid_t DarlingServer::Message::uid() const {
	struct ucred creds;

	if (copyCredentialsOut(creds)) {
		return creds.uid;
	} else {
		return -1;
	}
};

void DarlingServer::Message::setUID(uid_t uid) {
	_ensureCredentialsHeader();
	struct ucred creds;
	copyCredentialsOut(creds);
	creds.uid = uid;
	copyCredentialsIn(creds);
};

gid_t DarlingServer::Message::gid() const {
	struct ucred creds;

	if (copyCredentialsOut(creds)) {
		return creds.gid;
	} else {
		return -1;
	}
};

void DarlingServer::Message::setGID(gid_t gid) {
	_ensureCredentialsHeader();
	struct ucred creds;
	copyCredentialsOut(creds);
	creds.gid = gid;
	copyCredentialsIn(creds);
};

void DarlingServer::Message::profileReply(uint64_t done) {
	if (!done) return;
	_sendNotificationCallback = [done, previous = std::move(_sendNotificationCallback)] {
		RpcProfile::sent(done);
		if (previous) previous();
	};
}

std::function<void()> DarlingServer::Message::sendNotificationCallback() const {
	return _sendNotificationCallback;
};

void DarlingServer::Message::setSendNotificationCallback(std::function<void()> sendNotificationCallback) {
	_sendNotificationCallback = sendNotificationCallback;
};

std::function<void(int)> DarlingServer::Message::sendFailureCallback() const {
	return _sendFailureCallback;
};

void DarlingServer::Message::setSendFailureCallback(std::function<void(int)> sendFailureCallback) {
	_sendFailureCallback = sendFailureCallback;
};

//
// message queue
//

void DarlingServer::MessageQueue::push(Message&& message) {
	std::unique_lock lock(_lock);
	const bool wasEmpty = _messages.empty();
	_hasQueued.store(true, std::memory_order_release);
	_messages.push_back(std::move(message));

	if (wasEmpty) {
		auto callback = _messageArrivalNotificationCallback;
		lock.unlock();
		if (callback) {
			callback();
		}
	}
};

std::optional<DarlingServer::Message> DarlingServer::MessageQueue::pop() {
	std::scoped_lock lock(_lock);
	if (_messages.size() > 0) {
		Message message = std::move(_messages.front());
		_messages.pop_front();
		_hasQueued.store(!_messages.empty(), std::memory_order_release);
		return message;
	} else {
		return std::nullopt;
	}
};

static std::atomic<uint64_t> outgoingDropped{0};
static std::atomic<uint64_t> incomingDropped{0};

uint64_t DarlingServer::MessageQueue::outgoingDropCount() {
	return outgoingDropped;
};

uint64_t DarlingServer::MessageQueue::incomingDropCount() {
	return incomingDropped;
};

void DarlingServer::MessageQueue::drainTo(std::vector<Message>& out) {
	out.clear();
	std::scoped_lock lock(_lock);
	while (!_messages.empty()) {
		out.push_back(std::move(_messages.front()));
		_messages.pop_front();
	}
	_hasQueued.store(false, std::memory_order_release);
};

bool DarlingServer::MessageQueue::waitsAfter(int error) {
	switch (error) {
		case EAGAIN:
		case ENOBUFS:
		case ENOMEM:
			return true;
		case EBADF:
		case ENOTSOCK:
		case EFAULT:
			throw std::system_error(error, std::generic_category(), "Failed to send messages through socket");
		case EPIPE:
		case ENOENT:
		case ECONNREFUSED:
			// The client is gone. Nobody waits for this message.
			return false;
		default:
			messageLog.error() << "Dropping outgoing message (its client gets no reply): " << strerror(error) << " (" << ++outgoingDropped << " so far)" << messageLog.endLog;
			return false;
	}
};

int DarlingServer::MessageQueue::retryTimeoutMs() const {
	static constexpr int outOfMemoryMs = 2;
	std::scoped_lock lock(_lock);
	return (_outOfMemory && !_messages.empty()) ? outOfMemoryMs : -1;
};

bool DarlingServer::MessageQueue::trySendDirect(int socket, Message& message) {
	if (hasQueuedFast()) {
		return false;
	}

	struct msghdr hdr = message.rawHeader();
	if (message.descriptorCount() == 0) {
		hdr.msg_control = nullptr;
		hdr.msg_controllen = 0;
	}
	if (hdr.msg_name != nullptr) {
		if (message.address().isEmpty()) {
			hdr.msg_name = nullptr;
			hdr.msg_namelen = 0;
		}
	}

	for (;;) {
		ssize_t ret = ::sendmsg(socket, &hdr, MSG_DONTWAIT | MSG_NOSIGNAL);
		if (ret >= 0) {
			auto cb = message.sendNotificationCallback();
			if (cb) {
				cb();
			}
			return true;
		}
		if (errno == EINTR) {
			continue;
		}
		const int error = errno;
		if (waitsAfter(error)) {
			return false;
		}
		if (auto failureCallback = message.sendFailureCallback()) {
			failureCallback(error);
		}
		return true;
	}
};

bool DarlingServer::MessageQueue::sendMany(int socket) {
	bool canSendMore = true;
	// run after `_lock` is released: a failure callback may wake a thread that pushes to this queue
	std::vector<std::pair<std::function<void(int)>, int>> failures;
	{
	std::scoped_lock lock(_lock);
	const bool wasOutOfMemory = _outOfMemory;
	_outOfMemory = false;
	struct mmsghdr mmsgs[16];
	size_t len = 0;
	int ret = 0;

	while (ret >= 0) {
		len = 0;
		for (size_t i = 0; i < _messages.size() && i < sizeof(mmsgs) / sizeof(*mmsgs); ++i) {
			mmsgs[i].msg_hdr = _messages[i].rawHeader();
			mmsgs[i].msg_len = 0;
			if (_messages[i].descriptorCount() == 0) {
				mmsgs[i].msg_hdr.msg_control = nullptr;
				mmsgs[i].msg_hdr.msg_controllen = 0;
			}

			// some systems report EINVAL when sending to an address filled with null bytes.
			if (_messages[i].address().isEmpty()) {
				mmsgs[i].msg_hdr.msg_name = nullptr;
				mmsgs[i].msg_hdr.msg_namelen = 0;
			}

			++len;
		}

		if (len == 0) {
			break;
		}

		ret = sendmmsg(socket, mmsgs, len, MSG_DONTWAIT);

		if (ret < 0) {
			const int err = errno;
			if (err != EINTR) {
				if (waitsAfter(err)) {
					_outOfMemory = err != EAGAIN;
					// Logged once per stall, not at every retry.
					if (_outOfMemory && !wasOutOfMemory) {
						messageLog.error() << "Cannot send messages (" << strerror(err) << "); retrying shortly" << messageLog.endLog;
					}
					canSendMore = false;
					break;
				}
				if (auto failureCb = _messages.front().sendFailureCallback()) {
					failures.emplace_back(std::move(failureCb), err);
				}
				// sendmmsg() reports an error only for the first message. Drop it and send the others.
				_messages.pop_front();
			}
			ret = 0;
		}

		for (size_t i = 0; i < ret; ++i) {
			auto cb = _messages.front().sendNotificationCallback();
			_messages.pop_front();
			if (cb) {
				cb();
			}
		}
	}
	_hasQueued.store(!_messages.empty(), std::memory_order_release);
	}

	for (auto& [failureCb, err] : failures) {
		try {
			failureCb(err);
		} catch (const std::exception& e) {
			messageLog.error() << "Send failure callback threw: " << e.what() << messageLog.endLog;
		} catch (...) {
			messageLog.error() << "Send failure callback threw an unknown exception" << messageLog.endLog;
		}
	}

	return canSendMore;
};

bool DarlingServer::MessageQueue::receiveMany(int socket, size_t budget) {
	if (!budget) throw std::invalid_argument("Empty receive budget");
	bool canReadMore = true;
	std::unique_lock lock(_lock);
	static constexpr size_t kBatchSize = 64;
	if (_recvScratch.size() != kBatchSize) {
		_recvScratch.reserve(kBatchSize);
		while (_recvScratch.size() < kBatchSize) {
			_recvScratch.push_back(Message::createRecvBuffer(_recvBufSize, 4));
		}
		_recvMmsgs.resize(kBatchSize);
		for (size_t i = 0; i < kBatchSize; ++i) {
			_recvMmsgs[i].msg_hdr = _recvScratch[i].rawHeader();
			_recvMmsgs[i].msg_len = 0;
		}
		_recvDirty = 0;
	}
	int ret = 0;

	while (true) {
		for (size_t i = 0; i < _recvDirty; ++i) {
			_recvMmsgs[i].msg_hdr = _recvScratch[i].rawHeader();
			_recvMmsgs[i].msg_len = 0;
		}
		_recvDirty = 0;

		ret = recvmmsg(socket, _recvMmsgs.data(), std::min(kBatchSize, budget), MSG_CMSG_CLOEXEC | MSG_DONTWAIT, nullptr);

		if (ret < 0) {
			if (errno == EAGAIN) {
				_recvDirty = 1;
				canReadMore = false;
				break;
			} else if (errno == EINTR) {
				_recvDirty = 1;
				continue;
			} else if (errno == ENOMEM || errno == ENOBUFS) {
				// Nothing was taken from the socket. The caller asks again, since it may still be readable.
				messageLog.warning() << "The kernel is short of memory for incoming messages" << messageLog.endLog;
				_recvDirty = 1;
				lock.unlock();
				std::this_thread::sleep_for(std::chrono::milliseconds(1));
				lock.lock();
				break;
			} else {
				throw std::system_error(errno, std::generic_category(), "Failed to receive messages through socket");
			}
		}

		if (ret == 0) {
			_recvDirty = 1;
			canReadMore = false;
			break;
		}

		for (size_t i = 0; i < static_cast<size_t>(ret); ++i) {
			_recvScratch[i].markRecvFilled();
			_recvScratch[i].rawHeader() = _recvMmsgs[i].msg_hdr;
			if (_recvMmsgs[i].msg_hdr.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) {
				// The body or the descriptors did not fit, or this process has no free descriptor. The descriptors
				// that did arrive would be taken for others, so they close with the replaced buffer.
				messageLog.warning() << "Dropping an incoming message that did not fit (flags " << _recvMmsgs[i].msg_hdr.msg_flags << "; " << ++incomingDropped << " so far)" << messageLog.endLog;
				_recvScratch[i] = Message::createRecvBuffer(_recvBufSize, 4);
				continue;
			}
			_recvScratch[i].data().resize(_recvMmsgs[i].msg_len);
			_recvScratch[i].setAddress(Address(*(const struct sockaddr_un*)_recvMmsgs[i].msg_hdr.msg_name, _recvMmsgs[i].msg_hdr.msg_namelen));
			_messages.push_back(std::move(_recvScratch[i]));
			if (!_recvRecycle.empty()) {
				_recvScratch[i] = std::move(_recvRecycle.back());
				_recvRecycle.pop_back();
				_recvScratch[i].resetForRecv(_recvBufSize, 4);
			} else {
				_recvScratch[i] = Message::createRecvBuffer(_recvBufSize, 4);
			}
		}

		_recvDirty = static_cast<size_t>(ret) < kBatchSize ? static_cast<size_t>(ret) + 1 : kBatchSize;
		budget -= ret;
		if (!budget) break;
	}

	if (_messages.size() > 0) {
		auto callback = _messageArrivalNotificationCallback;
		lock.unlock();
		if (callback) {
			callback();
		}
	}

	return canReadMore;
};

void DarlingServer::MessageQueue::setMessageArrivalNotificationCallback(std::function<void()> messageArrivalNotificationCallback) {
	std::unique_lock lock(_lock);
	_messageArrivalNotificationCallback = messageArrivalNotificationCallback;
};

bool DarlingServer::MessageQueue::empty() const {
	std::unique_lock lock(_lock);
	return _messages.empty();
};

void DarlingServer::MessageQueue::recycleMessages(std::vector<Message>& batch) {
	static constexpr size_t kRecycleCap = 64;
	std::scoped_lock lock(_lock);
	for (auto& msg : batch) {
		if (_recvRecycle.size() >= kRecycleCap) {
			break;
		}
		if (msg.data().capacity() >= _recvBufSize) {
			_recvRecycle.push_back(std::move(msg));
		}
	}
	batch.clear();
};
