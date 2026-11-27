# IPFS alongside innovad

Innova does not embed an IPFS node. Nyx file attachments and Hyperfile talk to an
IPFS node over its HTTP API. Run kubo next to innovad; the wallet works without it,
only attachments need it.

## Run kubo

1. Install kubo: https://docs.ipfs.tech/install/command-line/
2. `ipfs init` (once)
3. `ipfs daemon`

The API listens on `127.0.0.1:5001`, which is innovad's default `-ipfsapi`. Keep it
on loopback; the API has no authentication.

As a service (Linux):

```
[Unit]
Description=IPFS daemon
After=network.target

[Service]
User=innova
ExecStart=/usr/local/bin/ipfs daemon --enable-gc
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

## Options

| Option | Default | Meaning |
|---|---|---|
| `-ipfsapi=<host:port>` | `127.0.0.1:5001` | IPFS HTTP API |
| `-ipfsfallback=<url>` | none | API used when `-ipfsapi` is unreachable (a pinning service exposing `/api/v0`) |
| `-ipfsproxy=<ip:port>` | `-tor`, else `-proxy`, else the bundled tor with `-nativetor` | SOCKS5 proxy for any non-loopback endpoint; `0` = none |
| `-ipfstimeout=<s>` | 600 | total time for one request |
| `-ipfsconnecttimeout=<s>` | 15 | connect time |
| `-ipfsmaxfile=<MiB>` | 100 | largest attachment |

Loopback endpoints are always reached directly; every other endpoint goes through
the proxy when one is configured.
With `-onlynet` set to Tor only and no proxy, non-loopback endpoints are refused.

Caps: an attachment is at most `-ipfsmaxfile` MiB (100), one request may take `-ipfstimeout` seconds (600) and a connect `-ipfsconnecttimeout` seconds (15).

## Attachments

The file is encrypted on the sender's machine with a fresh key, in 64 KiB AEAD
chunks behind an encrypted manifest (name, type, size, SHA-256). Only ciphertext
reaches IPFS, uploaded under the name `blob`. The CID and key travel inside the
end-to-end Nyx session message. The recipient fetches exactly the expected number
of bytes, checks every chunk and the manifest against the message, and writes the
file only if all of it verifies.

Anyone holding the CID can fetch the ciphertext; without the key it reveals only
its size. The object stays available while some node pins it: the sender's node
pins on upload.

RPC (needs `-enablefilerpc=1`):

```
innova-cli nyx session sendfile <from> <to> <path> [mime]
innova-cli nyx session messages <address> <peer>     # attachments carry an "attachment" object
innova-cli nyx session fetchfile <address> <logical_id> <dest-file-or-dir>
```

In the wallet: Nyx v2 > Chats, "Attach file..." in a direct chat; received
attachments show a Download link. Both show progress and can be cancelled.
