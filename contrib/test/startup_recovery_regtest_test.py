#!/usr/bin/env python3
"""Startup recovery, clean markers, truncated suffixes, and block imports.

Uses an existing binary. INNOVAD, RECOVERY_HEIGHT, RECOVERY_TIMEOUT and KEEP_DIR
override the defaults. Failed runs retain their temporary data directory.
"""

import base64
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


BINARY = Path(os.environ.get("INNOVAD", Path(__file__).resolve().parents[2] / "src/innovad"))
HEIGHT = int(os.environ.get("RECOVERY_HEIGHT", "2000"))
TIMEOUT = int(os.environ.get("RECOVERY_TIMEOUT", "900"))
ROLLBACK = re.compile(r"Startup recovery : rolled back to height (\d+)")


def wait_for(predicate, description, timeout=TIMEOUT):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("timed out: " + description)


class Node:
    def __init__(self, root, name, rpc_port, p2p_port, connect_port, source=False):
        self.path = root / name
        self.path.mkdir()
        self.process = None
        self.output = None
        self.rpc_port = rpc_port
        self.p2p_port = p2p_port
        config = {
            "regtest": 1, "server": 1, "rpcuser": "recovery",
            "rpcpassword": "recovery-test", "rpcport": rpc_port,
            "port": p2p_port, "bind": "127.0.0.1", "listen": 1,
            "connect": "127.0.0.1:" + str(connect_port), "dnsseed": 0,
            "nobootstrap": 1, "nosmsg": 1, "idns": 0, "staking": 0,
            "nofinalityvoting": 1, "upnp": 0, "listenonion": 0,
            "shrinkdebugfile": 0, "ibdbatchalways": 1, "ibdbatchsize": 64,
            "getdatablockbatch": 1 if source else 16,
        }
        (self.path / "innova.conf").write_text(
            "".join(str(key) + "=" + str(value) + "\n" for key, value in config.items())
        )

    @property
    def marker(self):
        return self.path / "regtest/INNOVA_CLEAN_SHUTDOWN"

    def log(self):
        path = self.path / "regtest/debug.log"
        return path.read_text(errors="replace") if path.exists() else ""

    def rpc(self, method, *params):
        token = base64.b64encode(b"recovery:recovery-test").decode()
        request = urllib.request.Request(
            "http://127.0.0.1:" + str(self.rpc_port),
            json.dumps({"method": method, "params": list(params), "id": 1}).encode(),
            {"Authorization": "Basic " + token, "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            value = json.load(response)
        if value["error"]:
            raise RuntimeError(value["error"])
        return value["result"]

    def start(self, *extra_args, wait_ready=True):
        loaded = self.log().count("Done loading")
        self.output = (self.path / "process.log").open("ab")
        self.process = subprocess.Popen(
            [str(BINARY), "-datadir=" + str(self.path), "-regtest", "-daemon=0", *extra_args],
            stdout=self.output, stderr=subprocess.STDOUT,
        )
        if not wait_ready:
            return

        def ready():
            if self.process.poll() is not None:
                raise AssertionError(str(self.path) + " exited during startup")
            try:
                self.rpc("getblockcount")
                return self.log().count("Done loading") > loaded
            except (OSError, urllib.error.URLError, RuntimeError):
                return False

        wait_for(ready, "RPC startup")
        assert not self.marker.exists(), "startup left a clean marker"

    def kill(self):
        self.process.kill()
        self.process.wait(timeout=30)
        self.output.close()
        assert not self.marker.exists(), "SIGKILL created a clean marker"

    def stop(self):
        if self.process is None or self.process.poll() is not None:
            return
        self.rpc("stop")
        assert self.process.wait(timeout=120) == 0, "unclean stop exit status"
        self.output.close()
        assert self.marker.exists(), "ordered stop did not write a clean marker"


def truncate_from_block(node, raw_block):
    files = sorted((node.path / "regtest").glob("blk*.dat"))
    assert files, "no block files"
    magic = files[0].read_bytes()[:4]
    frame = magic + struct.pack("<I", len(raw_block)) + raw_block
    found = False
    for path in files:
        offset = 0 if found else path.read_bytes().find(frame)
        if offset < 0:
            continue
        found = True
        with path.open("r+b") as block_file:
            block_file.truncate(offset)
            block_file.flush()
            os.fsync(block_file.fileno())
    assert found, "suffix boundary not found"


def write_import(node, path, first, last):
    files = sorted((node.path / "regtest").glob("blk*.dat"))
    magic = files[0].read_bytes()[:4]
    with path.open("wb") as output:
        for height in range(first, last + 1):
            raw = bytes.fromhex(node.rpc("getblock", node.rpc("getblockhash", height), 0))
            output.write(magic + struct.pack("<I", len(raw)) + raw)


def check_recovery_before_import(log, height):
    rollbacks = ROLLBACK.findall(log)
    assert rollbacks == [str(height)], "import did not consume the original rollback target"
    imports = list(re.finditer(r"Loaded \d+ blocks \(", log))
    assert imports, "import did not complete"
    assert log.index("Startup recovery : rolled back") < imports[-1].start(), \
        "import ran before startup recovery"


def check_local_repair_before_recovery(log, height):
    repaired = "Repaired block data at height " + str(height) + ";"
    assert repaired in log, "local import did not restore the missing body"
    assert log.index(repaired) < log.index("Startup recovery : rolled back")
    assert "Block data repair mode: fetching missing blocks" not in log, \
        "startup waited for peers despite a complete local repair file"


def main():
    assert BINARY.is_file() and os.access(BINARY, os.X_OK), "set INNOVAD to an existing binary"
    assert HEIGHT >= 600, "RECOVERY_HEIGHT must leave room to interrupt sync"
    root = Path(tempfile.mkdtemp(prefix="innova-startup-recovery-"))
    leases = []
    nodes = []
    passed = False
    print("data directory:", root, flush=True)
    try:
        for _ in range(5):
            lease = socket.socket()
            lease.bind(("127.0.0.1", 0))
            leases.append(lease)
        ports = [lease.getsockname()[1] for lease in leases]
        source = Node(root, "source", ports[0], ports[1], ports[4], source=True)
        victim = Node(root, "victim", ports[2], ports[3], ports[4])
        nodes = [victim, source]
        for lease in leases[:4]:
            lease.close()
        source.start()
        source.rpc("setgenerate", True, HEIGHT)
        wait_for(lambda: source.rpc("getblockcount") >= HEIGHT, "source mining")
        source.rpc("setgenerate", False, 0)
        expected = source.rpc("getbestblockhash")
        supply = source.rpc("getinfo")["moneysupply"]

        victim.start()
        victim.rpc("addnode", "127.0.0.1:" + str(source.p2p_port), "onetry")
        interrupted = []

        def syncing():
            height = victim.rpc("getblockcount")
            assert height < HEIGHT, "sync completed before SIGKILL; increase RECOVERY_HEIGHT"
            if height >= 300:
                interrupted.append(height)
                return True
            return False

        wait_for(syncing, "partial sync beyond a durable batch")
        victim.kill()
        # Keep an outbound peer configured for recovery before RPC is available.
        with (victim.path / "innova.conf").open("a") as config:
            config.write("connect=127.0.0.1:" + str(source.p2p_port) + "\n")
        before = len(ROLLBACK.findall(victim.log()))
        victim.start()
        recovered = ROLLBACK.findall(victim.log())
        assert len(recovered) == before + 1, "restart did not log exactly one rollback"
        assert int(recovered[-1]) < HEIGHT, "rollback did not retain a sync boundary"
        wait_for(lambda: victim.rpc("getbestblockhash") == expected, "resync after SIGKILL")
        assert victim.rpc("getinfo")["moneysupply"] == supply, "supply diverged"
        print("PASS: SIGKILL at height", interrupted[0], "recovered and resynced", flush=True)

        victim.stop()
        before = len(ROLLBACK.findall(victim.log()))
        victim.start()
        assert len(ROLLBACK.findall(victim.log())) == before, "clean restart rolled back"
        assert victim.rpc("getbestblockhash") == expected
        victim.stop()
        print("PASS: clean marker consumed without rollback", flush=True)

        files = sorted((victim.path / "regtest").glob("blk*.dat"))
        assert files, "no block files"
        tail = files[-1]
        assert tail.stat().st_size > 32
        with tail.open("r+b") as block_file:
            block_file.truncate(tail.stat().st_size - 32)
            block_file.flush()
            os.fsync(block_file.fileno())
        before = len(ROLLBACK.findall(victim.log()))
        victim.start()
        assert len(ROLLBACK.findall(victim.log())) == before + 1, "truncated tip did not roll back"
        assert "Block data repair complete; continuing startup" in victim.log()
        wait_for(lambda: victim.rpc("getbestblockhash") == expected, "resync after truncated tip")
        assert victim.rpc("getinfo")["moneysupply"] == supply
        victim.stop()
        print("PASS: unreadable tip repaired and resynced without another restart", flush=True)

        # Remove more bodies than the optional 288-block verification window.
        for args in ((), ("-checkblocks=1", "-checklevel=0")):
            first_missing = HEIGHT - 399
            raw = bytes.fromhex(source.rpc("getblock", source.rpc("getblockhash", first_missing), 0))
            truncate_from_block(victim, raw)
            log_start = len(victim.log())
            victim.start(*args)
            log = victim.log()[log_start:]
            assert log.count("has no data on disk; fetching it again") == 400
            assert ROLLBACK.findall(log) == [str(first_missing - 1)]
            wait_for(lambda: victim.rpc("getbestblockhash") == expected, "resync after 400 missing bodies")
            assert victim.rpc("getinfo")["moneysupply"] == supply
            victim.stop()
        print("PASS: 400 missing bodies repaired with default and reduced checks", flush=True)

        source.rpc("setgenerate", True, 16)
        wait_for(lambda: source.rpc("getblockcount") == HEIGHT + 16, "import suffix mining")
        source.rpc("setgenerate", False, 0)
        bootstrap_tip = source.rpc("getblockhash", HEIGHT + 8)
        loadblock_restart_tip = source.rpc("getblockhash", HEIGHT + 15)
        bootstrap = victim.path / "regtest/bootstrap.dat"
        loadblock = root / "suffix.dat"
        write_import(source, bootstrap, HEIGHT, HEIGHT + 8)
        write_import(source, loadblock, HEIGHT + 8, HEIGHT + 16)
        bootstrap_missing = bytes.fromhex(source.rpc("getblock", source.rpc("getblockhash", HEIGHT), 0))
        loadblock_missing = bytes.fromhex(source.rpc("getblock", bootstrap_tip, 0))
        source.stop()

        # Keep peers offline so resync cannot hide a discarded import.
        truncate_from_block(victim, bootstrap_missing)
        victim.marker.unlink()
        log_start = len(victim.log())
        victim.start()
        assert victim.rpc("getbestblockhash") == bootstrap_tip, "bootstrap suffix was discarded"
        check_recovery_before_import(victim.log()[log_start:], HEIGHT - 1)
        check_local_repair_before_recovery(victim.log()[log_start:], HEIGHT)
        victim.stop()
        print("PASS: bootstrap repairs a missing body offline and preserves its suffix", flush=True)

        truncate_from_block(victim, loadblock_missing)
        victim.marker.unlink()
        log_start = len(victim.log())
        victim.start("-loadblock=" + str(loadblock), "-ibdbatchsize=1", wait_ready=False)
        assert victim.process.wait(timeout=TIMEOUT) == 0, "loadblock failed"
        victim.output.close()
        check_recovery_before_import(victim.log()[log_start:], HEIGHT + 7)
        check_local_repair_before_recovery(victim.log()[log_start:], HEIGHT + 8)
        log_start = len(victim.log())
        victim.start()
        assert ROLLBACK.findall(victim.log()[log_start:]) == [str(HEIGHT + 15)], \
            "loadblock left a stale rollback target"
        assert victim.rpc("getbestblockhash") == loadblock_restart_tip
        victim.stop()
        print("PASS: loadblock repairs a missing body offline before importing and exiting", flush=True)
        passed = True
    finally:
        for node in nodes:
            if node.process is not None and node.process.poll() is None:
                node.process.kill()
                node.process.wait(timeout=30)
        for lease in leases:
            lease.close()
        if passed and os.environ.get("KEEP_DIR") != "1":
            shutil.rmtree(root)
        else:
            print("retained:", root, flush=True)


if __name__ == "__main__":
    main()
