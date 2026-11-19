# Collateral-node registration for height 9,070,000

Mainnet switches to deterministic CN payments at **9,070,000**. Use the
15-day preparation window to confirm an on-chain registration before activation.
Existing collateral stays in place.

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
the later of 9,070,000 and 101 blocks after both collateral and registration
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
