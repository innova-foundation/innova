#!/bin/bash
# Copyright (c) 2026 The Innova developers
# Distributed under the MIT/X11 software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
# 10-node regtest fleet across the 5.2.0.5 fork F and DAGKnight height G under partitions, delayed
# links, withheld side chains and a shielded CN. FL_DUR sets the mixed-mining seconds.

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/testports.sh
source "$SCRIPT_DIR/lib/testports.sh"
iv5_ports_init dagknight_fleet_regtest_test || exit 1

INNOVA_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export FL_BIN="${INNOVAD:-$INNOVA_ROOT/src/innovad}"
export FL_RUN="$(iv5_test_dir "${FL_TEST_DIR:-/tmp/innova_dkfleet_$$}")"
export FL_PORT_BASE="$(iv5_port 0 33100)"

trap iv5_ports_release EXIT
python3 "$SCRIPT_DIR/dagknight_fleet_regtest.py"
rc=$?
[ "$rc" -eq 0 ] && [ -z "${FL_KEEP:-}" ] && rm -rf "$FL_RUN"
exit $rc
