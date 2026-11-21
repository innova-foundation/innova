# Collateral-node registration for height 9,345,100

Mainnet switches to deterministic CN payments at **9,345,100**. Upgrade and
confirm a visible registration before activation. Registration is available as
soon as the network's fork height is configured; there is no fixed preparation
window. Existing visible collateral stays in place.

1. Upgrade the node and the wallet holding its collateral. Keep the usual
   self-send of exactly **25,000 INN** and the existing CN configuration. Wait
   for the collateral's normal start confirmations.
2. Keep a separate, confirmed, unlocked transparent wallet output for the
   transaction fee. Registration never spends a 25,000 INN output for fees.
3. Fully unlock an encrypted collateral wallet (`walletpassphrase <passphrase>
   600 false`; run `walletlock` first if already unlocked for staking), then run
   the usual `collateralnode start`,
   `collateralnode start-alias <alias>`, or `collateralnode start-many`.
   These commands automatically broadcast registration whenever this network's
   fork height is configured, including before activation. They also accept
   their existing optional passphrase argument and relock the wallet afterward.
   For a remote hot node, run start-alias/start-many in the cold collateral wallet.
4. Check `collateralnode registration-status <alias>` in that wallet, or
   `collateralnode registration-status <txid> <vout>` on a synced node.
   With no arguments, the command lists configured and local active outpoints.
   Status works while the wallet is locked.

`registered` means a valid registration is confirmed for the unspent collateral;
`confirmations` counts its confirmations. For an alias, `pubkey_matches` must
also be true. `pending` and `pending_txid` identify an unconfirmed transaction in
the local mempool. `eligible_from_height` is the first possible payment height:
the later of 9,345,100 and 101 blocks after both collateral and registration
confirmation heights. `-1` means no eligible height can yet be calculated.
`eligible` applies to the next block; `not_eligible_reason` explains any wait or
key mismatch. Eligibility does not guarantee selection for every block.

Repeat starts reuse a pending registration and do not create another transaction
when the same outpoint and CN public key are already registered. Pending work is
retried every ten minutes, including after restart for configured nodes. Keep the
wallet fully unlocked when a new signature is needed; an already signed pending
transaction can be rebroadcast while locked. Missing fee funds and locked or
staking-only wallets produce errors: fund fees separately or fully unlock, then
repeat start. Do not move the collateral to fix a fee error.

Registrations can confirm before the fork. Historical blocks keep their payment
rules; valid registrations are collected during replay from genesis, and invalid
pre-fork records are ignored. Spending the collateral removes its eligibility.

Shielded CN registration also starts at **9,345,100**. Rewards are paid as a
shielded note inside the coinbase IV5 payload, never to a transparent address.
ICNS v1 (transparent payout key) attestations are never eligible.

1. Encrypt and unlock the wallet, create or restore its IV5 seed, and prepare an
   older shielded self-transfer note of exactly **25,000 INN**. Keep its seed
   backup and issued-address count. `collateralnode collateral-notes` lists
   candidates. A fresh shield or move can link the registration by amount and
   timing; the wallet imposes a seed-derived migration delay.
2. Run `collateralnode registershielded [txhash:index]` to inspect the candidate,
   then add `confirm`. The wallet holds the note, builds a 345-byte payout
   capsule to a fresh IV5 receiving address, checks that it opens it again, and
   publishes it in a fee-paying private stamp. After 100 confirmations of that
   publication and the migration delay, the wallet submits the attestation that
   binds the capsule to the note's key image. The periodic CN loop does this;
   `collateralnode advanceshielded <keyimage>` does it now.
3. Check `collateralnode statusshielded [keyimage]`. An attestation confirmed at
   height H can first be selected for H + 101. Each reward is output 0 of the
   coinbase payload with its amount disclosed; the wallet derives the note's
   spend key from the capsule and credits it. A reward spends through the
   ordinary private path once its anchor is mature.
4. Use `collateralnode retireshielded <keyimage>` to retire the CN with one
   atomic self-transfer of its collateral note. The spend removes eligibility
   in that block; the block's payment still uses its parent state.

Visible and shielded candidates compete for the same deterministic payment.
Both use a seed from 80 blocks behind the parent, clamped to genesis. Eligibility
and removals use the parent state. `collateralnode current` and `winners` show
shielded selections as well as visible ones. Pools must use the template's
`coinbasetxn` when it is present, passing `payoutscript` in the request.

From the fork every note spend anchors to an epoch that ended at least the
coinbase maturity (65 blocks) before its block, and a note finality vote is
valid from 64 blocks after its boundary. This keeps shielded rewards as mature
as transparent ones when spent.

The collateral note, its funding path and the reward address stay hidden. The
permanent key image K, its capsule, every reward leaf and amount, and its
eventual exit are publicly linked. A key image can be attested only once.
Finality voting, mixing and ordinary transfers exclude live collateral,
including after seed restoration without a local registration record. A seed
restore rescans capsule publications and recovers every reward.
