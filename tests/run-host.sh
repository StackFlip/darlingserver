#!/bin/bash
# Usage: tests/run-host.sh <test> [source-root]
#
#   listener_batch runs the receive, publication and epoll timeout sections with real descriptors.
#   registration checks delayed construction, sender ordering, conflicting IDs and retry.
#   mach_profile checks observation-only classification of Mach message shapes.
#   message_profile checks RPC timestamps and direct and queued send completion.
# Builds tests/host/<test>_test.cpp and runs it. No darlingserver build is needed.
#   inline_mig checks Mach and semaphore continuation re-parking.
#   inline_suspend exercises real contended mutex waits on calls and continuations.
#   sync_ipc   checks special reply workloop handoff and destination teardown.
#   sq_state   exercises task counters, batch framing and the real deallocation loop.
#   message_*  links <source-root>/src/message.cpp, compiled unchanged (real sockets, real MessageQueue).
#   filesystem_identity  header-only: includes <source-root>/internal-include/filesystem-identity.hpp unchanged;
#              real bind mounts of a tmpfs in a new user namespace.
#   workqueue_*  header-only: includes <source-root>/internal-include/darlingserver/workers.hpp unchanged;
#              SINGLE_THREADED=0 builds it as the multi-threaded queue.
#   registry   header-only: includes the real Registry template with forward-declared Process/Thread;
#              exercises native locking and allocation-failure rollback.
#   stack_pool links the real StackPool with native mappings; checks bounded retention and reuse.
#   monitor_registration includes the monitor registry and Monitor methods cut out of
#              <source-root>/src/server.cpp, with native epoll, descriptors and allocation failures.
#   vchroot    includes the real getter, setter, RPC methods and generated destructor;
#              checks replacement failures and path replies with native descriptors.
#   logging    links <source-root>/src/logging.cpp, compiled unchanged against stand-in server, process
#              and thread headers (tests/host/logging-stubs).
#   call_*     includes Call::callFromMessage cut verbatim out of <source-root>/src/call.cpp
#              (tests/host/extract-function.py) against stand-in types (tests/host/call_stubs.hpp).
#   system_config  links <source-root>/src/system-config.cpp and duct-tape/src/csr.c, compiled unchanged;
#              <sys/csr.h> comes from the imported XNU headers.
#   process_fork_architecture  includes the Process constructor cut out of <source-root>/src/process.cpp
#              (tests/host/process-ctor-inc.sh); checks architecture and native lifetime descriptor ownership.
#   process_region_lookup  includes Process::memoryRegionInfo() and getNextRegion() cut out of
#              <source-root>/src/process.cpp (tests/host/extract-static.sh) with the maps helpers they call, and checks
#              that a lookup of an unmapped address is answered without reading the maps text, and that the maps
#              text is read through Thread::runBlocking(). A Process stand-in looks up this process.
#   process_state  includes closeInheritedFds() and sanitizeProcessState() cut out of
#              <source-root>/src/darlingserver.cpp (tests/host/extract-static.sh).
#   prefix_preinit  includes wipeDir() and darlingPreInit() cut out of <source-root>/src/darlingserver.cpp
#              (tests/host/extract-static.sh) and runs them on prefixes in a private directory.
#   launchd_handshake  includes sendReadyByte() and readReadyByte() cut out of
#              <source-root>/src/darlingserver.cpp (tests/host/extract-static.sh).
#   fatal_frame  checks where xsim/fatal_frame.hpp finds the program counter and frames of x86_64 and arm64 threads.
#   arm64_step  links <source-root>/duct-tape/src/arm64-step.c, compiled unchanged.
#   rpc_ring   links <source-root>/rpc/rpc-ring-memory.c, compiled unchanged.
#   overlay_usable  includes overlayIsUsable() cut out of <source-root>/src/darlingserver.cpp
#              (tests/host/extract-static.sh): injected errors, and real overlays in a new user namespace.
#   guest_core_limit  includes guestCoreLimit() cut out of <source-root>/src/darlingserver.cpp
#              (tests/host/extract-static.sh) and crashes a child under the limit it gives.
#   hw_breakpoints  links <source-root>/src/hw-breakpoints.cpp, compiled unchanged; arms real perf breakpoint events
#              on itself where the host allows them, and skips those checks where it does not.
#   socket_path_length  includes checkSocketPathLength() cut out of <source-root>/src/server.cpp
#              (tests/host/extract-static.sh); paths under, at and over the sun_path limit.
#   prefix_setup  links <source-root>/src/prefix-setup.cpp, compiled unchanged, and runs it as the
#              current (unprivileged) user in a private directory.
#   run_mode  links <source-root>/src/run-mode.cpp, compiled unchanged; checks the mode decision, in
#              children that make their own user namespaces, and the libexec override rule.
#   thread_discovery  includes findThreadByStackHint() cut out of <source-root>/src/thread.cpp
#              (tests/host/extract-static.sh) and runs it against the threads of a child process.
#   exec_event  includes registerListeningKqchan() and _notifyListeningKqchannels() cut out of
#              <source-root>/src/process.cpp; checks which execs a kqueue reports.
#   kernel_sync includes Thread::kernelSync() cut out of <source-root>/src/thread.cpp;
#              checks native early completion and controlled notification lifetime ordering.
#   kqchan_send_stall  includes Kqchan::setup() and the send methods cut out of <source-root>/src/kqchan.cpp
#              (tests/host/kqchan-send-inc.sh) with the real <source-root>/src/message.cpp and the monitor registry
#              from src/server.cpp; sendmmsg() fails with ENOBUFS and ENOMEM on request, and a native epoll loop dispatches monitors.
#   microthread_migration  includes the scheduler, continuation, suspend and return functions cut out of
#              <source-root>/src/thread.cpp (tests/host/microthread-inc.sh) and migrates a microthread across OS threads.
#   blocking_offload  includes Thread::runBlocking() and the scheduler, suspend and resume functions cut out of
#              <source-root>/src/thread.cpp with the real workers.hpp, and checks that calls go on while one call's
#              blocking work runs; BENCH="<seconds> [calls]" also prints a latency benchmark.
#   iosurface_registry  links <source-root>/src/iosurface.cpp, compiled unchanged.
#   sent_signals  checks which signals are reported to EVFILT_SIGNAL when they are sent and which when they are handled.
#   task_for_pid_permission  header-only: checks who may suspend another process (xsim/task_for_pid_permission.h).
#   load_validity  checks the required toolchain and root certificate paths for lsd and SpringBoard.
#   platform_identity  links <source-root>/src/platform-identity.cpp, compiled unchanged, and the host's libcrypto.
#   main_image_arch  checks the main executables that xsim/main_image_join.hpp and proc_platform.hpp accept, for
#              x86_64 and arm64 programs.
#   executable_boothash  checks the value of the apple string executable_boothash (xsim/executable_boothash.hpp) with the
#              real <source-root>/xsim/codesign.c.
#   attribute_watches  header-only: includes xsim/attribute_watches.hpp; real files, inotify, eventfd and epoll.
#   sandbox_call12  header-only: includes darlingserver/sandbox-call12.hpp; handles of btrfs, ext4 and XFS and real files
#              below TMPDIR (use a folder on the file system to check).
#   sandbox_tokens  header-only: includes xsim/sandbox_tokens.hpp and sandbox_token_path.hpp.
#   memory_entry_extent  header-only: includes duct-tape/src/memory-entry-extent.h; checks the pages an entry covers for
#              4 KiB and 16 KiB programs, and the ranges that are refused.
#   file_signature  links <source-root>/xsim/codesign.c, compiled unchanged; checks the hash page sizes that
#              F_ADDFILESIGS_RETURN accepts from x86_64 and arm64 processes.
#   code_signing  links <source-root>/src/code-signing.cpp and trust-store.cpp with the parser and runs
#              against tests/fixtures/codesign; also checks what tools/dc-trustcache.py writes.
#   codesign   links <source-root>/src/codesign (the code signature parser), compiled unchanged, the host's
#              libcrypto and libxml2, and runs against tests/fixtures/codesign of this checkout.
# SANITIZE overrides the sanitizer list (ASan needs far more address space than `ulimit -v` allows).
# <source-root> defaults to this checkout; pass a checkout or `git archive` of another revision to
# run the same test against it (that is how a test is shown to fail before its fix).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
test=$1
root=$(cd "${2:-$here/..}" && pwd)
cxx=${CXX:-c++}
cc=${CC:-cc}
work=$(mktemp -d)
arg=$work
trap 'rm -rf "$work"' EXIT

flags="-std=c++17 -g -O0 -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined -I$root/internal-include"
fiber_asan=0
case ,${SANITIZE:-address,undefined}, in
	*,address,*) fiber_asan=1 ;;
esac
case $test in
	mach_profile)
		"$here/host/extract-static.sh" "$root/duct-tape/src/traps.c" dtape_profile_mach_begin dtape_profile_mach_send dtape_profile_mach_receive > "$work/mach-profile.inc"
		$cc -std=gnu11 -Wall -Wextra -Werror -g -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$root/duct-tape/include" -I"$work" -o "$work/t" "$here/host/mach_profile_test.c"
		;;
	inline_ports)
		"$here/host/extract-static.sh" "$root/duct-tape/src/task.c" try_current_space can_adjust_refs dtape_try_port_batch > "$work/ports.inc"
		$cc -std=gnu11 -Wall -Wextra -Werror -g -fsanitize=${SANITIZE:-address,undefined} \
			-fno-sanitize-recover=undefined -I"$root/include" -I"$work" -o "$work/t" "$here/host/inline_ports_test.c"
		;;
	dtape_mutex)
		"$here/host/extract-static.sh" "$root/duct-tape/src/locks.c" dtape_mutex_unlink dtape_mutex_lock dtape_mutex_try_lock dtape_mutex_unlock > "$work/mutex.inc"
		$cxx $flags -pthread -I"$work" -o "$work/t" "$here/host/dtape_mutex_test.cpp"
		;;
	sync_ipc)
		sh "$here/host/sync-ipc-inc.sh" "$root" > "$work/sync-ipc.inc"
		$cc -std=gnu11 -Wall -Wextra -Werror -g -fsanitize=${SANITIZE:-address,undefined} \
			-fno-sanitize-recover=undefined -I"$work" -o "$work/t" "$here/host/sync_ipc_test.c"
		;;
	sq_state)
		"$here/host/extract-static.sh" "$root/duct-tape/src/task.c" dtape_mach_port_deallocate_batch > "$work/batch.inc"
		sed -n '/^kern_return_t thread_set_state(.*{/,/^}/p' "$root/duct-tape/src/thread.c" >> "$work/batch.inc"
		$cc -std=gnu11 -Wall -Wextra -Werror -g -fsanitize=${SANITIZE:-address,undefined} \
			-I"$root/include" -I"$root/duct-tape/internal-include" -DBATCH_INC="\"$work/batch.inc\"" \
			-o "$work/t" "$here/host/sq_state_test.c"
		;;
	listener_batch)
		sed -n '/constexpr size_t receiveBudget =/,/if (_wakeupFired)/p' "$root/src/server.cpp" | sed '$d' > "$work/listener.inc"
		grep "int ret = epoll_wait(_epollFD" "$root/src/server.cpp" > "$work/wait.inc"
		$cxx $flags -I"$work" -pthread -o "$work/t" "$here/host/listener_batch_test.cpp" \
			"$root/src/message.cpp" "$root/src/utility.cpp" "$here/host/log_stub.cpp"
		;;
	message_*)
		$cxx $flags -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/message.cpp" "$here/host/log_stub.cpp"
		;;
	sandbox_call12)
		$cxx $flags -I"$root/xsim" -Wall -Wextra -Werror -o "$work/t" "$here/host/sandbox_call12_test.cpp"
		;;
	filesystem_identity)
		$cxx -I"$root/internal-include" $flags -Wall -Wextra -Werror -o "$work/t" "$here/host/filesystem_identity_test.cpp"
		;;
	workqueue_*)
		echo "#define LIBEXEC_PATH \"/usr/local/libexec/darling\"" > "$work/darling-config.h" # config.hpp only needs these two names
		$cxx $flags -I"$work" -pthread -DDSERVER_SINGLE_THREADED=${SINGLE_THREADED:-1} -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	registry)
		$cxx -I"$here/host/registry-stubs" $flags -Wall -Wextra -Werror -pthread \
			-o "$work/t" "$here/host/registry_test.cpp"
		;;
	stack_pool)
		$cxx $flags -Wall -Wextra -Werror -pthread -o "$work/t" \
			"$here/host/stack_pool_test.cpp" "$root/src/stack-pool.cpp"
		;;
	monitor_registration)
		sh "$here/host/monitor-registration-inc.sh" "$root" "$work/monitor_registration.inc"
		$cxx $flags -Wall -Wextra -Werror -pthread -DMONITOR_REGISTRATION_INC="\"$work/monitor_registration.inc\"" \
			-o "$work/t" "$here/host/monitor_registration_test.cpp" "$root/src/utility.cpp"
		;;
	kqchan_try)
		"$here/host/extract-static.sh" "$root/duct-tape/src/kqchan.c" kqchan_try_queue dtape_kqchan_mach_port_try_modify dtape_kqchan_mach_port_try_fill > "$work/kqtry.inc"
		sed -n '/^struct DarlingServer::Kqchan::MachPort::MachPortState {/,/^};/p' "$root/src/kqchan.cpp" > "$work/drain.inc"
		"$here/host/extract-static.sh" "$root/src/kqchan.cpp" DarlingServer::Kqchan::MachPort::_tryDrain >> "$work/drain.inc"
		$cxx $flags -I"$work" -o "$work/t" "$here/host/kqchan_try_test.cpp"
		;;
	vchroot)
		sh "$here/host/vchroot-inc.sh" "$root" "$work/vchroot"
		$cxx $flags -Wall -Wextra -Werror -pthread -I"$work/vchroot/include" \
			-DVCHROOT_PROCESS_INC="\"$work/vchroot/process.inc\"" -DVCHROOT_CALL_INC="\"$work/vchroot/call.inc\"" \
			-DVCHROOT_DESTRUCTOR_INC="\"$work/vchroot/destructor.inc\"" -DVCHROOT_UTILITY_SOURCE="\"$root/src/utility.cpp\"" \
			-o "$work/t" "$here/host/vchroot_test.cpp"
		;;
	kqchan_send_stall)
		sh "$here/host/monitor-registration-inc.sh" "$root" "$work/monitor_registration.inc"
		sh "$here/host/kqchan-send-inc.sh" "$root" "$work/kqchan_send.inc"
		$cxx -I"$here/host/kqchan-stubs" $flags -pthread -DMONITOR_REGISTRATION_INC="\"$work/monitor_registration.inc\"" \
			-DKQCHAN_SEND_INC="\"$work/kqchan_send.inc\"" -o "$work/t" "$here/host/${test}_test.cpp" \
			"$root/src/message.cpp" "$root/src/utility.cpp" "$here/host/log_stub.cpp"
		;;
	logging)
		$cxx -I"$here/host/logging-stubs" $flags -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/logging.cpp"
		;;
	registration)
		python3 "$here/host/extract-function.py" "$root/src/call.cpp" "$work/call.inc"
		echo '#define LIBEXEC_PATH "/usr/local/libexec/darling"' > "$work/darling-config.h"
		$cxx $flags -I"$work" -I"$root/include" -pthread -DDSERVER_SINGLE_THREADED=${SINGLE_THREADED:-1} -DCALL_FROM_MESSAGE_INC="\"$work/call.inc\"" \
			-o "$work/t" "$here/host/registration_test.cpp" "$root/src/utility.cpp"
		;;
	call_*)
		python3 "$here/host/extract-function.py" "$root/src/call.cpp" "$work/call.inc"
		batch_flags=
		if [ "$test" = call_refused_pending ] && grep -q '^std::shared_ptr<DarlingServer::Call> handleMachPortDeallocateBatch(' "$root/src/call.cpp"; then
			"$here/host/extract-static.sh" "$root/src/call.cpp" sendVmFastReply handleMachPortDeallocateBatch > "$work/call_batch.inc"
			batch_flags="-I$root/include -DCALL_BATCH_INC=\"$work/call_batch.inc\""
		fi
		$cxx $flags $batch_flags -I"$here/host" -I"$root/include" -DCALL_FROM_MESSAGE_INC="\"$work/call.inc\"" -o "$work/t" \
			"$here/host/${test}_test.cpp" "$root/src/utility.cpp"
		;;
	system_config)
		# -idirafter: only headers the host lacks (sys/csr.h, sys/appleapiopts.h) come from XNU
		xnu="-I$root/include -I$root/duct-tape/include -idirafter $root/duct-tape/xnu/bsd"
		$cc -g -O0 -fsanitize=${SANITIZE:-address,undefined} $xnu -c -o "$work/csr.o" "$root/duct-tape/src/csr.c"
		$cxx $flags $xnu -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/system-config.cpp" "$work/csr.o"
		;;
	process_fork_architecture)
		sh "$here/host/process-ctor-inc.sh" "$root" "$work/process_ctor.inc"
		process_fd_flags=
		if grep -q 'Architecture architecture, FD pipe' "$root/src/process.cpp"; then
			process_fd_flags=-DPROCESS_OWNS_LIFETIME_FD=1
		fi
		$cxx $flags $process_fd_flags -DPROCESS_CTOR_INC="\"$work/process_ctor.inc\"" -o "$work/t" \
			"$here/host/${test}_test.cpp" "$root/src/utility.cpp"
		;;
	process_region_lookup)
		sed -n '/^static bool parseMapsHex(/,/^std::shared_ptr<DarlingServer::FD> DarlingServer::Process::cachedProcMapsFdLocked()/p' "$root/src/process.cpp" | sed '$d' > "$work/process_maps.inc"
		"$here/host/extract-static.sh" "$root/src/process.cpp" DarlingServer::Process::memoryRegionInfo \
			DarlingServer::Process::getNextRegion > "$work/region_lookup.inc"
		$cxx $flags -I"$root/xsim" -DPROCESS_MAPS_INC="\"$work/process_maps.inc\"" \
			-DREGION_LOOKUP_INC="\"$work/region_lookup.inc\"" -o "$work/t" "$here/host/process_region_lookup_test.cpp"
		;;
	process_state)
		grep -q closeInheritedFds "$root/src/darlingserver.cpp" || { echo "SKIP: this fork has its own start-up code"; exit 0; }
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" closeInheritedFds sanitizeProcessState > "$work/process_state.inc"
		$cxx $flags -DPROCESS_STATE_INC="\"$work/process_state.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	prefix_preinit)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" wipeDir darlingPreInit > "$work/prefix_preinit.inc"
		$cxx $flags -DPREFIX_PREINIT_INC="\"$work/prefix_preinit.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
    ;;
	launchd_handshake)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" sendReadyByte readReadyByte > "$work/launchd_handshake.inc"
		$cxx $flags -DLAUNCHD_HANDSHAKE_INC="\"$work/launchd_handshake.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	fatal_frame)
		$cxx $flags -I"$root/xsim" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	arm64_step)
		$cc -std=gnu11 -Wall -Wextra -g -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$root/duct-tape/internal-include" -o "$work/t" "$here/host/${test}_test.c" "$root/duct-tape/src/arm64-step.c"
		;;
	rpc_ring)
		$cc -std=gnu11 -Wall -Wextra -g -pthread -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$root/include" -I"$root/internal-include" -o "$work/t" "$here/host/${test}_test.c" "$root/rpc/rpc-ring-memory.c"
		;;
	overlay_usable)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" overlayIsUsable > "$work/overlay_usable.inc"
		$cxx $flags -DOVERLAY_USABLE_INC="\"$work/overlay_usable.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	guest_core_limit)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" guestCoreLimit > "$work/guest_core_limit.inc"
		$cxx $flags -DGUEST_CORE_LIMIT_INC="\"$work/guest_core_limit.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	socket_path_length)
		"$here/host/extract-static.sh" "$root/src/server.cpp" DarlingServer::checkSocketPathLength > "$work/socket_path_length.inc"
		$cxx $flags -DSOCKET_PATH_LENGTH_INC="\"$work/socket_path_length.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	hw_breakpoints)
		# GCC does not know the flag_enum attribute of the duct-tape headers.
		$cxx $flags -Wall -Wextra -Werror -Wno-attributes -I"$root/duct-tape/include" -o "$work/t" \
			"$here/host/${test}_test.cpp" "$root/src/hw-breakpoints.cpp"
		;;
	prefix_setup)
		$cxx $flags -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/prefix-setup.cpp"
		;;
	run_mode)
		echo "#define LIBEXEC_PATH \"/usr/local/libexec/darling\"" > "$work/darling-config.h"
		$cxx $flags -I"$work" -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/run-mode.cpp"
		;;
	thread_discovery)
		grep -q findThreadByStackHint "$root/src/thread.cpp" || { echo "SKIP: this fork finds threads another way"; exit 0; }
		"$here/host/extract-static.sh" "$root/src/thread.cpp" findThreadByStackHint > "$work/thread_discovery.inc"
		$cxx $flags -pthread -DTHREAD_DISCOVERY_INC="\"$work/thread_discovery.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	exec_event)
		"$here/host/extract-static.sh" "$root/src/process.cpp" DarlingServer::Process::registerListeningKqchan \
			DarlingServer::Process::_notifyListeningKqchannels > "$work/exec_event.inc"
		$cxx $flags -Wall -Wextra -Werror -DEXEC_EVENT_INC="\"$work/exec_event.inc\"" -o "$work/t" "$here/host/exec_event_test.cpp"
		;;
	kernel_sync)
		"$here/host/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::kernelSync > "$work/kernel_sync.inc"
		$cxx $flags -Wall -Wextra -Werror -pthread -DKERNEL_SYNC_INC="\"$work/kernel_sync.inc\"" \
			-o "$work/t" "$here/host/kernel_sync_test.cpp"
		;;
	inline_try|inline_mig|inline_suspend|microthread_migration)
		sh "$here/host/microthread-inc.sh" "$root" "$work/microthread.inc"
		fiber_opt=
		if [ "$test" = microthread_migration ]; then
			fiber_opt=-O2
		elif [ "$test" = inline_try ]; then
			"$here/host/extract-static.sh" "$root/duct-tape/xnu/osfmk/kern/sync_sema.c" dtape_semaphore_try_adjust > "$work/semaphore.inc"
		elif [ "$test" = inline_suspend ]; then
			"$here/host/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::_deactivateCallLocked \
				DarlingServer::Thread::pushCallReplyRaw > "$work/reply.inc"
			"$here/host/extract-static.sh" "$root/duct-tape/src/locks.c" dtape_mutex_unlink dtape_mutex_lock dtape_mutex_unlock > "$work/mutex.inc"
		fi
		$cxx $flags $fiber_opt -pthread -I"$work" -DDSERVER_ASAN=$fiber_asan -DMICROTHREAD_INC='"microthread.inc"' \
			-o "$work/t" "$here/host/${test}_test.cpp"
		;;
	blocking_offload)
		sh "$here/host/microthread-inc.sh" "$root" "$work/microthread.inc"
		sh "$here/host/extract-static.sh" "$root/src/thread.cpp" blockingWorkQueue \
			DarlingServer::Thread::runBlocking >> "$work/microthread.inc"
		echo "#define LIBEXEC_PATH \"/usr/local/libexec/darling\"" > "$work/darling-config.h"
		$cxx $flags -pthread -DDSERVER_ASAN=$fiber_asan -I"$work" -DDSERVER_SINGLE_THREADED=${SINGLE_THREADED:-1} \
			-DMICROTHREAD_INC="\"$work/microthread.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		"$work/t" ${BENCH:+bench $BENCH}
		exit
		;;
	iosurface_registry)
		$cxx $flags -I"$root/include" -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/iosurface.cpp"
		;;
	sent_signals|task_for_pid_permission)
		$cxx $flags -Wall -Wextra -Werror -I"$root/xsim" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	load_validity)
		$cxx $flags -I"$root/xsim" -DXSIM_USE_OPENSSL_SHA256=1 -o "$work/t" "$here/host/${test}_test.cpp" -lcrypto
		;;
	platform_identity)
		$cxx $flags -I"$root/include" -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/platform-identity.cpp" -lcrypto
		;;
	codesign)
		# -idirafter: only <kern/cs_blobs.h> comes from XNU
		$cc -std=gnu11 -g -O0 -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$root/include" -idirafter "$root/duct-tape/xnu/osfmk" $(pkg-config --cflags libxml-2.0) -o "$work/t" \
			"$here/host/${test}_test.c" "$root/src/codesign/dc_codesign.c" "$root/src/codesign/dc_entitlements.c" \
			-lcrypto $(pkg-config --libs libxml-2.0)
		arg=$here/fixtures/codesign
		;;
	main_image_arch)
		$cxx $flags -I"$root/xsim" -o "$work/t" "$here/host/${test}_test.cpp" -lcrypto
		;;
	executable_boothash)
		$cc -std=gnu11 -g -O0 -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$root/xsim" -c -o "$work/codesign.o" "$root/xsim/codesign.c"
		$cxx $flags -I"$root/xsim" -o "$work/t" "$here/host/${test}_test.cpp" "$work/codesign.o"
		;;
	memory_entry_extent)
		$cc -std=gnu11 -g -O0 -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined -Wall -Werror \
			-I"$root/duct-tape/src" -o "$work/t" "$here/host/${test}_test.c"
		;;
	file_signature)
		$cc -std=gnu11 -g -O0 -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$root/xsim" -o "$work/t" "$here/host/${test}_test.c" "$root/xsim/codesign.c"
		;;
	code_signing)
		# src/code-signing.cpp and src/trust-store.cpp with the parser and duct-tape/src/csr.c, compiled
		# unchanged; only <kern/cs_blobs.h> and <sys/csr.h> come from XNU. The trust store that
		# tools/dc-trustcache.py writes is checked too when python3 and openssl are there.
		xnu="-I$root/include -I$root/duct-tape/include -idirafter $root/duct-tape/xnu/osfmk -idirafter $root/duct-tape/xnu/bsd"
		san="-fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined"
		$cc -std=gnu11 -g -O0 $san $xnu $(pkg-config --cflags libxml-2.0) -c "$root/src/codesign/dc_codesign.c" -o "$work/dc_codesign.o"
		$cc -std=gnu11 -g -O0 $san $xnu $(pkg-config --cflags libxml-2.0) -c "$root/src/codesign/dc_entitlements.c" -o "$work/dc_entitlements.o"
		$cc -g -O0 $san $xnu -c "$root/duct-tape/src/csr.c" -o "$work/csr.o"
		$cxx $flags $xnu -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/code-signing.cpp" "$root/src/trust-store.cpp" \
			"$work/dc_codesign.o" "$work/dc_entitlements.o" "$work/csr.o" -lcrypto $(pkg-config --libs libxml-2.0)
		mkdir "$work/data"
		set -- "$here/fixtures/codesign" "$work/data"
		if command -v python3 >/dev/null && command -v openssl >/dev/null; then
			tool=$root/tools/dc-trustcache.py
			python3 "$tool" genkey "$work/tool.key" >/dev/null
			python3 "$tool" add "$work/tool-store" 1e010f88a0f10df1da428fb53fad98a1637453ba --key "$work/tool.key" >/dev/null
			python3 "$tool" add "$work/tool-store" c3e41403df5753a157520767cbf90e56d9ffa33f --key "$work/tool.key" >/dev/null
			python3 "$tool" verify "$work/tool-store" --pub "$work/tool.pub" >/dev/null
			set -- "$@" "$work/tool-store" "$work/tool.pub"
		fi
		"$work/t" "$@"
		exit
		;;
	attribute_watches)
		$cxx $flags -Wall -Wextra -Werror -I"$root/xsim" -pthread -o "$work/t" "$here/host/attribute_watches_test.cpp"
		;;
	sandbox_tokens)
		$cxx $flags -I"$root/xsim" -Wl,--wrap=getrandom,--wrap=fopen -pthread -o "$work/t" "$here/sandbox_tokens.cpp"
		;;
	*)
		echo "unknown test: $test" >&2
		exit 2
		;;
esac
"$work/t" "$arg"
