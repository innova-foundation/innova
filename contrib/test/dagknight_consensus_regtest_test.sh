#!/bin/bash
# Copyright (c) 2026 The Innova developers
# Distributed under the MIT/X11 software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# DAGKnight consensus across height G on a 3-node regtest, plus a 4th node fed the same DAG in a
# scrambled order. Exit 0 only when every check passes.

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init dagknight_consensus_regtest_test || exit 1

INNOVA_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export DK_BIN="${INNOVAD:-$INNOVA_ROOT/src/innovad}"
export DK_DATA="$INNOVA_ROOT/src/test/data"
export DK_RUN="$(iv5_test_dir "${DK_TEST_DIR:-/tmp/innova_dagknight_$$}")"
export DK_P2P="$(iv5_port 0 32731),$(iv5_port 1 32732),$(iv5_port 2 32733),$(iv5_port 3 32734)"
export DK_RPC="$(iv5_port 16 32741),$(iv5_port 17 32742),$(iv5_port 18 32743),$(iv5_port 19 32744)"
export DK_G="${DK_G:-120}"

trap iv5_ports_release EXIT
python3 "$SCRIPT_DIR/dagknight_consensus_regtest.py"
rc=$?
[ "$rc" -eq 0 ] && [ -z "${DK_KEEP:-}" ] && rm -rf "$DK_RUN"
exit $rc
