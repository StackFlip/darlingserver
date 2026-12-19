#pragma once

#include <darlingserver/utility.hpp>
#include <condition_variable>
#include <exception>
#include <deque>
#include <memory>
#include <mutex>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <sys/eventfd.h>

namespace DarlingServer {
	// The listener owns admission, publication and the per-sender FIFOs.
	// Only the first request crosses to the constructor thread. Start the
	// next constructor after publication so it can find a newly born parent.
	template<class Request, class Entry>
	class RegistrationQueue {
	public:
		using Factory = std::shared_ptr<Entry> (*)(Request&);
		struct Job {
			Request first;
			Factory create;
			std::deque<Request> waiting;
			std::shared_ptr<Entry> process;
			std::exception_ptr error;

			Job(Request&& request, Factory factory): first(std::move(request)), create(factory) {}
		};

	private:
		FD _ready{eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)};
		std::unordered_map<pid_t, Job*> _pending;
		std::deque<std::unique_ptr<Job>> _jobs;
		std::mutex _lock;
		std::condition_variable _wake;
		Job* _active = nullptr;
		bool _stop = false;
		std::thread _worker;

		void run() {
			std::unique_lock lock(_lock);
			for (;;) {
				_wake.wait(lock, [&] { return _stop || _active; });
				if (_stop) return;
				auto job = _active;
				lock.unlock();
				try {
					job->process = job->create(job->first);
				} catch (...) {
					job->error = std::current_exception();
				}
				lock.lock();
				_active = nullptr;
				while (eventfd_write(fd(), 1) < 0 && errno == EINTR) {}
			}
		}

		void startNext() {
			std::lock_guard lock(_lock);
			_active = _jobs.front().get();
			_wake.notify_one();
		}

	public:
		RegistrationQueue() {
			if (!_ready) throw std::system_error(errno, std::generic_category(), "registration eventfd");
			_worker = std::thread(&RegistrationQueue::run, this);
		}

		~RegistrationQueue() {
			{
				std::lock_guard lock(_lock);
				_stop = true;
			}
			_wake.notify_one();
			_worker.join();
		}

		int fd() const { return _ready.fd(); }
		bool empty() const { return _jobs.empty(); }

		bool hold(Request& request) {
			if (_pending.empty()) return false;
			auto it = _pending.find(request.pid());
			if (it == _pending.end()) return false;
			it->second->waiting.push_back(std::move(request));
			return true;
		}

		void begin(Request&& request, Factory create) {
			auto pid = request.pid();
			auto job = std::make_unique<Job>(std::move(request), create);
			auto [it, inserted] = _pending.emplace(pid, job.get());
			if (!inserted) throw std::logic_error("Duplicate pending process");
			try {
				_jobs.push_back(std::move(job));
			} catch (...) {
				_pending.erase(it);
				throw;
			}
			if (_jobs.size() == 1) startNext();
		}

		std::unique_ptr<Job> complete() {
			eventfd_t count;
			while (eventfd_read(fd(), &count) < 0) {
				if (errno != EINTR) throw std::system_error(errno, std::generic_category(), "registration completion");
			}
			std::lock_guard lock(_lock);
			auto job = std::move(_jobs.front());
			_jobs.pop_front();
			_pending.erase(job->first.pid());
			return job;
		}

		void published() {
			if (!_jobs.empty()) startNext();
		}
	};

	class Message;
	class Process;
	using ProcessRegistrations = RegistrationQueue<Message, Process>;
}
