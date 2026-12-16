#!/bin/sh
# Compile the backend and the XNU handoff and detach paths against host spies.
set -eu
ipc=$1/duct-tape/xnu/osfmk/ipc
grep -E '^#define (PORT_SYNC_LINK_|IPC_PORT_ADJUST_)' "$ipc/ipc_port.h"
for function in filt_machport_stash_port ipc_port_recv_update_inheritor \
    ipc_port_send_turnstile_complete ipc_port_adjust_special_reply_port_locked \
    filt_machport_turnstile_complete_port filt_wldetach_sync_ipc; do
    case "$function" in
        filt_*) file=$ipc/ipc_pset.c ;;
        *) file=$ipc/ipc_port.c ;;
    esac
    # XNU puts the return type on the line before the function name.
    awk -v name="$function" '
        index($0, name "(") == 1 { print previous; body = 1 }
        body { print }
        body && /^}/ { found = 1; exit }
        { previous = $0 }
        END { exit !found }
    ' "$file"
done
sed '/^#include /d' "$1/duct-tape/src/sync-ipc-backend.c"
