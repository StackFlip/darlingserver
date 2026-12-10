/**
 * This file is part of Darling.
 *
 * Copyright (C) 2022 Darling developers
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

#include <darlingserver/stack-pool.hpp>

#include <unistd.h>
#include <sys/mman.h>
#include <assert.h>
#include <system_error>

#if DSERVER_ASAN
	#include <sanitizer/asan_interface.h>
#endif

namespace {
	struct TlsStackSlot {
		DarlingServer::StackPool* owner = nullptr;
		void* base = nullptr;
		size_t size = 0;
		bool useGuardPages = false;
		std::shared_ptr<std::atomic<bool>> alive;

		~TlsStackSlot();
	};

	thread_local TlsStackSlot g_tlsStackSlot;

	TlsStackSlot::~TlsStackSlot() {
		if (!base) {
			return;
		}
		if (owner && alive && alive->load(std::memory_order_acquire)) {
			DarlingServer::StackPool::Stack tmp;
			tmp.base = base;
			tmp.size = size;
			tmp.usesGuardPages = useGuardPages;
			base = nullptr;
			// Bypass TLS slot while tearing down thread
			owner->_pushLocked(tmp.base);
			return;
		}
		if (useGuardPages) {
			const size_t pageSize = static_cast<size_t>(sysconf(_SC_PAGESIZE));
			(void)munmap(static_cast<char*>(base) - pageSize, size + pageSize * 2);
		} else {
			(void)munmap(base, size);
		}
		base = nullptr;
	}
} // namespace

bool DarlingServer::StackPool::Stack::isValid() const {
	return base != nullptr && size != 0;
};

DarlingServer::StackPool::Stack::operator bool() const {
	return isValid();
};

DarlingServer::StackPool::StackPool(size_t idleStackCount, size_t stackSize, bool useGuardPages):
	_idleStackCount(idleStackCount),
	_stackSize(stackSize),
	_useGuardPages(useGuardPages),
	_alive(std::make_shared<std::atomic<bool>>(true))
{
	_stacks.reserve(_idleStackCount);
	const size_t initialCount = _idleStackCount < 16 ? _idleStackCount : 16;
	for (size_t i = 0; i < initialCount; ++i) {
		_stacks.push_back(_allocate(_stackSize, _useGuardPages));
	}
};

DarlingServer::StackPool::~StackPool() {
	if (_alive) {
		_alive->store(false, std::memory_order_release);
	}
	std::scoped_lock lock(_mutex);
	for (void* base : _stacks) {
		_free(base, _stackSize, _useGuardPages);
	}
	_stacks.clear();
};

void DarlingServer::StackPool::_pushLocked(void* base) {
	std::scoped_lock lock(_mutex);
	if (_stacks.size() >= _idleStackCount) {
		_free(base, _stackSize, _useGuardPages);
	} else {
		_stacks.push_back(base);
	}
};

void* DarlingServer::StackPool::_allocate(size_t stackSize, bool useGuardPages) {
	void* stack = NULL;
	static const size_t pageSize = static_cast<size_t>(sysconf(_SC_PAGESIZE));

	if (useGuardPages) {
		stack = mmap(NULL, stackSize + pageSize * 2, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	} else {
		stack = mmap(NULL, stackSize, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	}

	if (stack == MAP_FAILED) {
		throw std::system_error(errno, std::generic_category());
	}

	if (useGuardPages) {
		mprotect(stack, pageSize, PROT_NONE);
		stack = (char*)stack + pageSize;
		mprotect((char*)stack + stackSize, pageSize, PROT_NONE);
	}

	return stack;
};

void DarlingServer::StackPool::_free(void* stack, size_t stackSize, bool useGuardPages) {
	static const size_t pageSize = static_cast<size_t>(sysconf(_SC_PAGESIZE));

	if (useGuardPages) {
		if (munmap((char*)stack - pageSize, stackSize + pageSize * 2) < 0) {
			throw std::system_error(errno, std::generic_category());
		}
	} else {
		if (munmap(stack, stackSize) < 0) {
			throw std::system_error(errno, std::generic_category());
		}
	}
};

void DarlingServer::StackPool::allocate(Stack& stack) {
	if (g_tlsStackSlot.base && g_tlsStackSlot.owner == this &&
	    g_tlsStackSlot.size == _stackSize && g_tlsStackSlot.useGuardPages == _useGuardPages) {
		stack.base = g_tlsStackSlot.base;
		stack.size = g_tlsStackSlot.size;
		stack.usesGuardPages = g_tlsStackSlot.useGuardPages;
		g_tlsStackSlot.base = nullptr;
		return;
	}

	std::scoped_lock lock(_mutex);

	if (_stacks.size() > 0) {
		// great, we can use one from the pool

		stack.base = _stacks.back();
		stack.size = _stackSize;
		stack.usesGuardPages = _useGuardPages;

		_stacks.pop_back();
	} else {
		// we don't have any available, so we have to allocate one now
		stack.base = _allocate(_stackSize, _useGuardPages);
		stack.size = _stackSize;
		stack.usesGuardPages = _useGuardPages;
	}
};

void DarlingServer::StackPool::free(Stack& stack) {
	// for now, we only support a single standard stack size and guard page usage
	assert(stack.size == _stackSize);
	assert(stack.usesGuardPages == _useGuardPages);

#if !DSERVER_ASAN
	if (!g_tlsStackSlot.base) {
		g_tlsStackSlot.owner = this;
		g_tlsStackSlot.base = stack.base;
		g_tlsStackSlot.size = stack.size;
		g_tlsStackSlot.useGuardPages = stack.usesGuardPages;
		g_tlsStackSlot.alive = _alive;
		stack = Stack();
		return;
	}
#endif

	std::scoped_lock lock(_mutex);

	if (_stacks.size() >= _idleStackCount) {
		// we have more stacks than we want;
		// just free this one
		_free(stack.base, stack.size, stack.usesGuardPages);
	} else {
		// let's keep this one around
		_stacks.push_back(stack.base);

#if DSERVER_ASAN
		// make sure to unpoison this memory region, since it might be re-used later
		__asan_unpoison_memory_region(stack.base, stack.size);
#endif
	}

	stack = Stack();
};
