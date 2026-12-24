Required update before the hard fork at block 9,438,240 (F). IDNS commit-reveal registration activates at F; DAGKnight consensus activates at block 9,738,000.

Before F (stakers):
- From F, finality votes come from one private voting note of at least 500 INN instead of transparent coins. Prepare it at least 3 days (864 epochs, 259,200 blocks) before F.
- Either run `finalityprovision true` with at least 500 INN under a full wallet unlock (a random 1 to 3 day delay follows), or designate a private note received by transfer with `finalityvotenote designate <txid:index>` (no delay).
- After that a staking-only unlock is enough to vote. Check `finalityvotenote list` (`delay_remaining_blocks` must be 0 before F) and keep `finalityvotemode=auto`, so transparent coins keep voting until F.
- An epoch after F is certified once at least 2 note votes from different wallets are included. The staking guide published with this release covers install, sync, both options and troubleshooting.

New:
- IDNS: private name records and a local resolver (loopback by default); commit-reveal registration activates at F (9,438,240).
- DAGKnight consensus ordering activates at block 9,738,000.
- Nyx v2 messenger in the wallet, with file attachments stored on IPFS through an optional kubo node over its HTTP API, routed over Tor when the node is Tor-only. See `docs/ipfs.md`.

Changes and fixes:
- Mainnet: fixes the halt at block 8,939,041; a node now reselects a held heavier tip on its own, and fetches competing DAG leaves it missed.
- Chain selection: one equal-work tie rule (lower hash) for the best tip, DAG tip and selected parent.
- IV5: the tree store recovers correctly after a reorg across an epoch, without stalling block connection.
- Bootstrap: the download is checked against the GitHub release checksum, and its tip must equal a compiled checkpoint.
- Reorg: a node holding a large refused side branch no longer stalls RPC; repeated refusal log lines are summarised.
- Sync, IBD and reindex fixes.
- Qt: the wallet stays responsive during sync and long operations.
- Security fixes.
