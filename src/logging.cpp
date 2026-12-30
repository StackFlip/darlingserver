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
#include <darlingserver/server.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/process.hpp>
#include <filesystem>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <execinfo.h>
#include <fcntl.h>
#include <ucontext.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <cstdio>
#include "crash-report.hpp"

#define DEFAULT_LOG_CUTOFF DarlingServer::Log::Type::Error

static const char* alwaysLoggedCategories[] = {
	//"kprintf",
};

static int ensureLogFile() {
	// NOTE: we use POSIX file APIs because we want to append each message to the log file atomically,
	//       and as far as i can tell, C++ fstreams provide no such guarantee (that they won't write in chunks).
	static int logFile = []() {
		std::filesystem::path path(DarlingServer::Server::sharedInstance().prefix() + "/private/var/log/dserver.log");
		std::filesystem::create_directories(path.parent_path());
		return open(path.c_str(), O_WRONLY | O_APPEND | O_CREAT, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
	}();
	return logFile;
}

DarlingServer::Log::Log(std::string category):
	_category(category)
{
	for (size_t i = 0; i < sizeof(alwaysLoggedCategories) / sizeof(*alwaysLoggedCategories); ++i) {
		if (strcmp(alwaysLoggedCategories[i], _category.c_str()) == 0) {
			_alwaysLog = true;
			break;
		}
	}
};

std::atomic<int> DarlingServer::Log::_cachedMinLevel{-1};

DarlingServer::Log::Type DarlingServer::Log::_minLevel() {
	static const Type logMinLevel = []() {
		auto val = getenv("DSERVER_LOG_LEVEL");
		Type level = DEFAULT_LOG_CUTOFF;
		if (val) {
			if (strncmp(val, "err", 3) == 0) {
				level = Type::Error;
			} else if (strncmp(val, "warn", 4) == 0) {
				level = Type::Warning;
			} else if (strncmp(val, "info", 4) == 0) {
				level = Type::Info;
			} else if (strncmp(val, "debug", 5) == 0) {
				level = Type::Debug;
			}
		}
		_cachedMinLevel.store(static_cast<int>(level), std::memory_order_relaxed);
		return level;
	}();
	return logMinLevel;
};

namespace {
	struct CrashStack {
		static constexpr size_t SIZE = 64 * 1024;
		std::unique_ptr<char[]> memory{new char[SIZE]};

		CrashStack() {
			stack_t stack{};
			stack.ss_sp = memory.get();
			stack.ss_size = SIZE;
			sigaltstack(&stack, nullptr);
		};

		~CrashStack() {
			stack_t stack{};
			stack.ss_flags = SS_DISABLE;
			sigaltstack(&stack, nullptr);
		};
	};
}

void DarlingServer::Log::ensureCrashStack() {
	static thread_local CrashStack crashStack;
	(void)crashStack;
};

void DarlingServer::Log::ensureInitialized() {
	int fd = ensureLogFile();
	gCrashLogFd = fd;
	_cachedMinLevel.store(static_cast<int>(_minLevel()), std::memory_order_relaxed);

	ensureCrashStack();
	static bool crashInstalled = false;
	if (!crashInstalled) {
		crashInstalled = true;
		auto logStderrVal = getenv("DSERVER_LOG_STDERR");
		bool logToStderr = logStderrVal && strlen(logStderrVal) >= 1 &&
			(logStderrVal[0] == 't' || logStderrVal[0] == 'T' || logStderrVal[0] == '1');
		if (!logToStderr && fd >= 0) {
			if (fd != STDOUT_FILENO) {
				::dup2(fd, STDOUT_FILENO);
			}
			if (fd != STDERR_FILENO) {
				::dup2(fd, STDERR_FILENO);
			}
		}

		std::set_terminate(terminateHandler);

		struct sigaction sa{};
		sa.sa_sigaction = crashSignalHandler;
		sa.sa_flags = SA_SIGINFO | SA_RESETHAND | SA_ONSTACK;
		sigemptyset(&sa.sa_mask);
		sigaction(SIGABRT, &sa, nullptr);
		sigaction(SIGSEGV, &sa, nullptr);
		sigaction(SIGBUS, &sa, nullptr);
		sigaction(SIGILL, &sa, nullptr);
	}
};

void DarlingServer::Log::Stream::_initEnabled() {
	_buffer = std::make_unique<std::ostringstream>();
};

void DarlingServer::Log::Stream::_flushEnabled() {
	if (!_buffer) {
		return;
	}
	auto str = _buffer->str();
	if (!str.empty()) {
		_log._log(_type, std::move(str));
		_buffer->str(std::string());
		_buffer->clear();
	}
};

const char* DarlingServer::Log::_typeToString(Type type) {
	switch (type) {
		case Type::Debug:
			return "Debug";
		case Type::Info:
			return "Info";
		case Type::Warning:
			return "Warning";
		case Type::Error:
			return "Error";
		default:
			return "Unknown";
	}
};

void DarlingServer::Log::_log(Type type, std::string message) const {
	int logFile = ensureLogFile();

	static bool logToStderr = []() {
		auto val = getenv("DSERVER_LOG_STDERR");
		return val && strlen(val) >= 1 && (val[0] == 't' || val[0] == 'T' || val[0] == '1');
	}();

	if ((type < _minLevel() && !_alwaysLog) || logFile < 0) {
		return;
	}

	struct timespec time;
	clock_gettime(CLOCK_REALTIME, &time);
	double secs = (double)time.tv_sec + ((double)time.tv_nsec / 1.0e9);
	auto currentProcess = Process::currentProcess();
	auto currentThread = Thread::currentThread();
	char timestamp[64], context[160];
	const int stampSize = std::snprintf(timestamp, sizeof(timestamp), "[%.6f](", secs);
	int length = std::snprintf(context, sizeof(context), ", %s)", _typeToString(type));
	if (currentProcess) {
		length += std::snprintf(context + length, sizeof(context) - length, "[P:%lld(%lld)]",
			(long long)currentProcess->id(), (long long)currentProcess->nsid());
	}
	if (currentThread) {
		length += std::snprintf(context + length, sizeof(context) - length, "[T:%lld(%lld)]",
			(long long)currentThread->id(), (long long)currentThread->nsid());
	}
	context[length++] = ' ';
	char newline = '\n';
	iovec line[] = {
		{timestamp, static_cast<size_t>(stampSize)},
		{const_cast<char*>(_category.data()), _category.size()},
		{context, static_cast<size_t>(length)},
		{message.data(), message.size()},
		{&newline, 1},
	};
	auto append = [&](int fd) {
		while (::writev(fd, line, 5) < 0 && errno == EINTR) {}
	};
	append(logFile);
	if (logToStderr) append(STDERR_FILENO);
};
