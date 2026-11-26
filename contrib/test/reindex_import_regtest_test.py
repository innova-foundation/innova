#!/usr/bin/env python3
"""-reindex and bootstrap.dat import of a chain with shielded blocks.

Uses an existing binary. INNOVAD, REINDEX_HEIGHT and KEEP_DIR override the defaults.
"""

import base64
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


BINARY = Path(os.environ.get("INNOVAD", Path(__file__).resolve().parents[2] / "src/innovad"))
BOUNDARY = 311
HEIGHT = int(os.environ.get("REINDEX_HEIGHT", "345"))
TIMEOUT = 600


def wait_for(predicate, description, timeout=TIMEOUT):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError("timed out: " + description)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Node:
    def __init__(self, root, name):
        self.path = root / name
        self.path.mkdir()
        self.process = None
        self.output = None
        self.rpc_port = free_port()
        config = {
            "regtest": 1, "server": 1, "rpcuser": "reindex", "rpcpassword": "reindex-test",
            "rpcport": self.rpc_port, "port": free_port(), "bind": "127.0.0.1", "listen": 0,
            "dnsseed": 0, "nobootstrap": 1, "nosmsg": 1, "idns": 0, "staking": 0,
            "nofinalityvoting": 1, "upnp": 0, "listenonion": 0, "shrinkdebugfile": 0,
            "regtestboundaryb": BOUNDARY, "regtestiv5rehearsal": 1,
        }
        (self.path / "innova.conf").write_text(
            "".join(str(k) + "=" + str(v) + "\n" for k, v in config.items()))

    @property
    def regtest(self):
        return self.path / "regtest"

    def log(self):
        path = self.regtest / "debug.log"
        return path.read_text(errors="replace") if path.exists() else ""

    def rpc(self, method, *params, timeout=120):
        token = base64.b64encode(b"reindex:reindex-test").decode()
        request = urllib.request.Request(
            "http://127.0.0.1:" + str(self.rpc_port),
            json.dumps({"method": method, "params": list(params), "id": 1}).encode(),
            {"Authorization": "Basic " + token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                value = json.load(response)
        except urllib.error.HTTPError as e:
            value = json.load(e)
        if value["error"]:
            raise RuntimeError(value["error"])
        return value["result"]

    def start(self, *extra):
        loaded = self.log().count("Done loading")
        self.output = (self.path / "process.log").open("ab")
        self.process = subprocess.Popen(
            [str(BINARY), "-datadir=" + str(self.path), "-regtest", "-daemon=0", *extra],
            stdout=self.output, stderr=subprocess.STDOUT)

        def ready():
            if self.process.poll() is not None:
                raise AssertionError(str(self.path) + " exited during startup")
            try:
                self.rpc("getblockcount", timeout=5)
                return self.log().count("Done loading") > loaded
            except (OSError, urllib.error.URLError, RuntimeError):
                return False
        wait_for(ready, "RPC startup")

    def stop(self):
        if self.process is None or self.process.poll() is not None:
            return
        self.rpc("stop")
        assert self.process.wait(timeout=120) == 0, "unclean stop"
        self.output.close()

    def mine_to(self, height):
        while self.rpc("getblockcount") < height:
            self.rpc("setgenerate", True, height - self.rpc("getblockcount"))
            wait_for(lambda: self.rpc("getblockcount") >= height, "mining to %d" % height, 300)
        self.rpc("setgenerate", False, 0)


def tip(node):
    info = node.rpc("getinfo")
    return node.rpc("getblockcount"), node.rpc("getbestblockhash"), info["moneysupply"]


def main():
    assert BINARY.is_file() and os.access(BINARY, os.X_OK), "set INNOVAD to an existing binary"
    root = Path(tempfile.mkdtemp(prefix="innova-reindex-"))
    nodes = []
    passed = False
    print("data directory:", root, flush=True)
    try:
        source = Node(root, "source")
        nodes.append(source)
        source.start()
        source.mine_to(BOUNDARY + 20)
        source.rpc("encryptwallet", "reindex-wallet")
        try:
            source.rpc("stop", timeout=10)
        except (OSError, urllib.error.URLError, RuntimeError):
            pass
        source.process.wait(timeout=120)
        source.output.close()
        source.start()
        source.rpc("walletpassphrase", "reindex-wallet", 99999999)
        source.rpc("z_createiv5seed")
        shield = source.rpc("z_shieldall", timeout=600)
        print("shielded:", json.dumps(shield)[:120], flush=True)
        source.mine_to(HEIGHT)
        expected = tip(source)
        assert expected[0] == HEIGHT
        raw = [bytes.fromhex(source.rpc("getblock", source.rpc("getblockhash", h), 0))
               for h in range(1, HEIGHT + 1)]
        source.stop()
        print("PASS: built", HEIGHT, "blocks with a shield at", BOUNDARY + 20, flush=True)

        blk = sorted(source.regtest.glob("blk*.dat"))
        sizes = sum(p.stat().st_size for p in blk)
        source.start("-reindex")
        log = source.log()
        assert "Reindex: complete at height %d" % HEIGHT in log, "reindex did not report the tip"
        assert tip(source) == expected, "reindex ended at %r, expected %r" % (tip(source), expected)
        assert not (source.regtest / "reindex").exists(), "reindex directory left behind"
        assert sum(p.stat().st_size for p in sorted(source.regtest.glob("blk*.dat"))) >= sizes, \
            "block data shrank across the reindex"
        source.stop()
        source.start()
        assert tip(source) == expected, "restart after reindex moved the tip"
        source.stop()
        print("PASS: -reindex ends at the source tip", expected[0], flush=True)

        importer = Node(root, "importer")
        nodes.append(importer)
        importer.regtest.mkdir()
        magic = blk[0].read_bytes()[:4]
        with (importer.regtest / "bootstrap.dat").open("wb") as out:
            for block in raw:
                out.write(magic + struct.pack("<I", len(block)) + block)
        importer.start()
        assert tip(importer) == expected, "bootstrap import ended at %r" % (tip(importer),)
        assert (importer.regtest / "bootstrap.dat.old").exists(), "bootstrap.dat not retired"
        assert not (importer.regtest / "bootstrap.dat").exists()
        importer.stop()
        print("PASS: bootstrap.dat import ends at the source tip", flush=True)

        # A block that fails keeps the original files and does not report completion.
        bad = HEIGHT - 100
        frame = magic + struct.pack("<I", len(raw[bad - 1])) + raw[bad - 1]
        data = bytearray(blk[0].read_bytes())
        at = data.find(frame)
        assert at >= 0, "block frame not found"
        data[at + 8 + 81] ^= 0xff
        blk[0].write_bytes(bytes(data))
        source.start("-reindex")
        log = source.log()
        assert "Reindex: INCOMPLETE" in log, "a failed block still finished the reindex"
        assert source.rpc("getblockcount") < bad, "tip passed the failed block"
        kept = list((source.regtest / "reindex").glob("blk*.dat"))
        assert kept and kept[0].read_bytes() == bytes(data), "original block files not kept"
        source.stop()
        print("PASS: a failed block keeps reindex/ and reports the reindex incomplete", flush=True)

        broken = Node(root, "broken")
        nodes.append(broken)
        broken.regtest.mkdir()
        with (broken.regtest / "bootstrap.dat").open("wb") as out:
            for h, block in enumerate(raw, 1):
                if h == bad:
                    block = bytearray(block)
                    block[81] ^= 0xff
                out.write(magic + struct.pack("<I", len(block)) + bytes(block))
        broken.start()
        assert broken.rpc("getblockcount") < bad
        assert (broken.regtest / "bootstrap.dat").exists(), "a failed import retired bootstrap.dat"
        assert not (broken.regtest / "bootstrap.dat.old").exists()
        broken.stop()
        print("PASS: a failed bootstrap.dat import keeps the file", flush=True)
        passed = True
    finally:
        for node in nodes:
            if node.process is not None and node.process.poll() is None:
                node.process.kill()
                node.process.wait(timeout=30)
        if passed and os.environ.get("KEEP_DIR") != "1":
            shutil.rmtree(root)
        else:
            print("retained:", root, flush=True)
    print("ALL PASS", flush=True)


if __name__ == "__main__":
    main()
