# Mining pool notes: getblocktemplate and submitblock

## Coinbase

Build the coinbase from these `getblocktemplate` fields:

- `coinbasetxn.data`: when present (privacy coinbase), submit this coinbase unchanged. Its
  payload binds every output, so a rebuilt coinbase is invalid.
- `coinbase_required_outputs`: every coinbase output other than the pool payout and the
  collateralnode payment, in order, with exact `script` and `value`. This includes the DAG
  parent commitment, finality settlement outputs and mergeset payouts. Copy all of them.
- `coinbase_dag`: the DAG parent commitment script (also listed in
  `coinbase_required_outputs`). Its first parent is `previousblockhash`. Never mix the
  commitment of one template with the `previousblockhash` of another.
- `payee_script` / `payee` / `payee_amount`: the collateralnode payment. Prefer
  `payee_script`; it can be a script no address decodes to.
- `coinbasevalue`: the total of all coinbase outputs. The pool payout is
  `coinbasevalue` minus the required outputs and the payee amount.

Finality certificates and votes ride in the template's transactions and coinbase; take
`transactions` as given and do not drop or reorder them.

## Errors

- `getblocktemplate` failing with code -34 (`RPC_TEMPLATE_ERROR`) is transient: the node
  could not build a template on its current tip. Retry on the next poll; do not disable the
  coin on it.
- `submitblock` returns BIP22 strings, never an RPC error, for a refused block:
  - `stale-template`: the template's DAG parent set is no longer valid (the tip moved).
    Discard the job and fetch a new template.
  - `stale-prevblk`: the block was refused and its parent is no longer the tip. Fetch a new
    template.
  - `rejected`: the block is invalid on the current tip.
- Refetch the template on every new block notification (`blocknotify`) and at least every
  few seconds; the DAG parent set changes with sibling tips, not only with the height.
