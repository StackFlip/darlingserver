#!/usr/bin/env bash
# Run the real thread state, exception code and CPU type code for an x86_64, an i386 and an ARM64 task on this host.
# Usage: tests/task-architecture-state.sh [source-root]
# CC names the compiler and RUNNER a program to run the result with (for a cross-compiled one, qemu-aarch64 for example).
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# print each named function of thread.c, whose name may be on the line after its return type, through its closing brace
cut_out() {
    awk -v names="$*" '
        BEGIN { n = split(names, want, " ") }
        !on { for (i = 1; i <= n; i++) if (index($0, want[i] "(") && $0 !~ /;[ \t]*$/ && $0 !~ /^[ \t\/]/) {
            on = 1; found++; if ($0 ~ "^" want[i]) print previous } }
        on { print }
        on && /^};?$/ { on = 0; print "" }
        { previous = $0 }
        END { exit found == n ? 0 : 1 }
    ' "$root/duct-tape/src/thread.c"
}
cut_out dtape_thread_load_state_from_user dtape_thread_save_state_to_user dtape_thread_process_signal \
    thread_set_state_internal thread_get_state_internal >"$work/functions.inc" ||
    { echo "a function under test was not found in thread.c" >&2; exit 2; }

xnu=$root/duct-tape/xnu
mkdir -p "$work/include/mach" "$work/include/machine" "$work/include/i386" "$work/include/darlingserver"
ln -s "$xnu/osfmk/mach/i386" "$work/include/mach/i386"
ln -s "$xnu/osfmk/mach/arm" "$work/include/mach/arm"
# the few types the imported state headers take from the rest of XNU
cat >"$work/include/mach/message.h" <<'C'
#pragma once
#include <stdint.h>
typedef uint32_t natural_t, mach_msg_type_number_t;
typedef int boolean_t, integer_t;
#if __aarch64__ && !defined(__arm64__)
#define __arm64__ 1 /* as the server's build defines it */
#endif
C
printf '#pragma once\n#include <mach/message.h>\n' >"$work/include/mach/vm_types.h"
cat >"$work/include/mach/machine.h" <<'C'
#pragma once
typedef int cpu_type_t, cpu_subtype_t;
C
grep -hE '^#define[[:space:]]+(CPU_ARCH_ABI64|CPU_TYPE_(X86|ARM|ARM64)|CPU_SUBTYPE_(X86_64_ALL|I386_ALL|ARM64_ALL|INTEL.*))[[:space:](]' \
    "$xnu/osfmk/mach/machine.h" >>"$work/include/mach/machine.h"
printf '#pragma once\n#if __aarch64__\n#include <mach/arm/thread_status.h>\n#else\n#include <mach/i386/thread_status.h>\n#endif\n' >"$work/include/mach/thread_status.h"
mkdir -p "$work/include/mach/machine"
printf '#pragma once\n#if __aarch64__\n#include <mach/arm/_structs.h>\n#else\n#include <mach/i386/_structs.h>\n#endif\n' >"$work/include/mach/machine/_structs.h"
printf '#pragma once\n#include <mach/message.h>\n#if __aarch64__\n#include <mach/arm/thread_state.h>\n#else\n#include <mach/i386/thread_state.h>\n#endif\n' >"$work/include/mach/machine/thread_state.h"
printf '#pragma once\n#include <stdint.h>\ntypedef uint8_t __uint8_t;\n' >"$work/include/machine/types.h"
: >"$work/include/i386/eflags.h"
cat >"$work/include/darlingserver/rpc.h" <<'C'
#pragma once
typedef enum dserver_rpc_architecture {
	dserver_rpc_architecture_invalid, dserver_rpc_architecture_i386, dserver_rpc_architecture_x86_64,
	dserver_rpc_architecture_arm32, dserver_rpc_architecture_arm64,
} dserver_rpc_architecture_t;
C
# the test's enumerators against the ones the generator writes
tr -d ' \t\n' <"$root/scripts/generate-rpc-wrappers.py" |
    grep -q 'dserver_rpc_architecture_invalid,dserver_rpc_architecture_i386,dserver_rpc_architecture_x86_64,dserver_rpc_architecture_arm32,dserver_rpc_architecture_arm64' ||
    { echo "the architectures of generate-rpc-wrappers.py are not those of this test" >&2; exit 2; }

${CC:-cc} -std=gnu11 -g -O1 ${SANITIZE:+-fsanitize=$SANITIZE -fno-sanitize-recover=all} -Wall -Wno-unused-function -Wno-macro-redefined \
    -D__DARWIN_UNIX03=0 -D__DARLING__ -DFUNCTIONS_INC="\"$work/functions.inc\"" -I"$work/include" \
    -I"$root/duct-tape/internal-include" "$here/host/task_architecture_state_test.c" \
    "$root/duct-tape/src/thread-state.c" -o "$work/test"
${RUNNER:-} "$work/test"
