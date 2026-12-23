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

#ifndef _DARLINGSERVER_LOGGING_HPP_
#define _DARLINGSERVER_LOGGING_HPP_

#include <atomic>
#include <fstream>
#include <string>
#include <sstream>
#include <memory>

namespace DarlingServer {
	class Thread;
	class Process;

	class Log {
	public:
		enum class Type {
			Debug = 1,
			Info = 2,
			Warning = 3,
			Error = 4,
		};

	private:
		std::string _category;
		bool _alwaysLog = false;
		static std::atomic<int> _cachedMinLevel;

		void _log(Type type, std::string message) const;
		static const char* _typeToString(Type type);
		static Type _minLevel();

	public:
		Log(std::string category);

		Log(const Log&) = delete;
		Log& operator=(const Log&) = delete;
		Log(Log&&) = delete;
		Log& operator=(Log&&) = delete;

		static void ensureInitialized();

		// Gives the calling Linux thread its own stack for the crash handler, which could not report the overflow of a
		// microthread's stack on that same stack. Cheap when the thread already has one.
		static void ensureCrashStack();
		bool isEnabled(Type type) const {
			if (_alwaysLog) {
				return true;
			}
			int level = _cachedMinLevel.load(std::memory_order_relaxed);
			if (__builtin_expect(level < 0, 0)) {
				level = static_cast<int>(_minLevel());
			}
			return static_cast<int>(type) >= level;
		};

		static const struct EndLog {} endLog;

		class Stream;
		friend class Stream;

		inline Stream debug() const;
		inline Stream info() const;
		inline Stream warning() const;
		inline Stream error() const;
	};

	class Loggable {
	public:
		virtual void logToStream(Log::Stream& stream) const = 0;
	};

	class Log::Stream {
		friend class Log;

	private:
		Type _type;
		const Log& _log;
		bool _enabled;
		std::unique_ptr<std::ostringstream> _buffer;

		void _initEnabled();
		void _flushEnabled();

		Stream(Type type, const Log& log):
			_type(type),
			_log(log),
			_enabled(log.isEnabled(type))
		{
			if (__builtin_expect(_enabled, 0)) {
				_initEnabled();
			}
		};

	public:
		~Stream() noexcept {
			if (__builtin_expect(_enabled, 0)) {
				// Implicit diagnostics must not terminate an unwinding caller.
				try { _flushEnabled(); } catch (...) {}
			}
		};

		Stream(const Stream&) = delete;
		Stream& operator=(const Stream&) = delete;
		Stream(Stream&&) = delete;
		Stream& operator=(Stream&&) = delete;

		Stream& operator<<(EndLog value) {
			if (__builtin_expect(_enabled, 0)) {
				_flushEnabled();
			}
			return *this;
		};

		Stream& operator<<(const Loggable& loggable) {
			if (__builtin_expect(_enabled, 0)) {
				loggable.logToStream(*this);
			}
			return *this;
		};

		template<class T>
		std::enable_if_t<!std::is_base_of_v<Loggable, T>, Stream&> operator<<(const T& value) {
			if (__builtin_expect(_enabled, 0)) {
				*_buffer << value;
			}
			return *this;
		};
	};

	inline Log::Stream Log::debug() const {
		return Stream(Type::Debug, *this);
	};

	inline Log::Stream Log::info() const {
		return Stream(Type::Info, *this);
	};

	inline Log::Stream Log::warning() const {
		return Stream(Type::Warning, *this);
	};

	inline Log::Stream Log::error() const {
		return Stream(Type::Error, *this);
	};
};

#endif // _DARLINGSERVER_LOGGING_HPP_
