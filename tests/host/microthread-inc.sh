#!/bin/sh
set -eu
root=$1
out=$2
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sed -n '/struct XsimFiberContext {/,/void xsim_fiber_jump/p' "$root/internal-include/darlingserver/thread.hpp" > "$(dirname "$out")/fiber.inc"
awk '
	/^static thread_local .*currentThreadVar =/ { on = 1 }
	/^static DarlingServer::Log threadLog/ { on = 0 }
	on { print }
' "$root/src/thread.cpp" > "$out"
awk '/^static thread_local .*interruptedContinuation =/ { print }' "$root/src/thread.cpp" >> "$out"
sh "$here/extract-static.sh" "$root/src/thread.cpp" \
	callThrew processCallSafely DarlingServer::Thread::_syncDtapeCurrentCache \
	DarlingServer::Thread::currentThread \
	DarlingServer::Thread::microthreadWorker \
	DarlingServer::Thread::microthreadContinuation \
	DarlingServer::Thread::doWork \
	DarlingServer::Thread::suspend DarlingServer::Thread::resume \
	DarlingServer::Thread::setupKernelThread \
	DarlingServer::Thread::syscallReturn \
	DarlingServer::Thread::jumpToResume \
	DarlingServer::Thread::_handleInterruptEnterForCurrentThread >> "$out"
