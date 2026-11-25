#!/bin/bash
# Copyright (c) 2026 The Innova developers
# Distributed under the MIT/X11 software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# Competing blocks within the merge depth reach a miner two hops away; deeper ones are not relayed.
# Line topology n0 - n1 - n2. Exit 0 only when every check passes.

set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init competing_block_relay_regtest_test || exit 1

INNOVA_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export CR_BIN="${INNOVAD:-$INNOVA_ROOT/src/innovad}"
export CR_RUN="$(iv5_test_dir "${CR_TEST_DIR:-/tmp/innova_crelay_$$}")"
export CR_P2P="$(iv5_port 0 33731),$(iv5_port 1 33732),$(iv5_port 2 33733)"
export CR_RPC="$(iv5_port 16 33741),$(iv5_port 17 33742),$(iv5_port 18 33743)"
export CR_IDNS="$(iv5_port 32 33751),$(iv5_port 33 33752),$(iv5_port 34 33753)"

trap iv5_ports_release EXIT
python3 "$SCRIPT_DIR/competing_block_relay_regtest.py"
rc=$?
[ "$rc" -eq 0 ] && [ -z "${CR_KEEP:-}" ] && rm -rf "$CR_RUN"
exit $rc
