Required update before the hard fork at block 9,438,100 (F). DAGKnight ordering and IDNS commit-reveal activate at separate later heights, not set in this release.

Before F (stakers):
- From F, finality votes come from one private voting note of at least 500 INN instead of transparent coins. Prepare it at least 3 days (864 epochs, 259,200 blocks) before F.
- Either run `finalityprovision true` with at least 500 INN under a full wallet unlock (a random 1 to 3 day delay follows), or designate a private note received by transfer with `finalityvotenote designate <txid:index>` (no delay).
- After that a staking-only unlock is enough to vote. Check `finalityvotenote list` (`delay_remaining_blocks` must be 0 before F) and keep `finalityvotemode=auto`, so transparent coins keep voting until F.
- An epoch after F is certified once at least 2 note votes from different wallets are included. The staking guide published with this release covers install, sync, both options and troubleshooting.

New:
- IDNS: private name records and a local resolver (loopback by default); commit-reveal registration activates at its own later height.
- Nyx v2 messenger in the wallet, with file attachments stored on IPFS through an optional kubo node over its HTTP API, routed over Tor when the node is Tor-only. See `docs/ipfs.md`.

Changes and fixes:
- Bootstrap: the download is checked against the GitHub release checksum, and its tip must equal a compiled checkpoint.
- Sync, IBD and reindex fixes.
- Qt: the wallet stays responsive during sync and long operations.
- Security fixes.
