# EDCA Fee Validation — Two-Bead Example

A worked example of the cache-hit path: how a bead's committed-mempool state is
derived from its ancestors, and how a bead received from a peer is validated
against it.

**Rules assumed** (agreed design; `braidpool_spec.md:157-159` is to be updated
to match):

- Templates come only from cmempoold, which holds the same transactions on
  every node.
- A bead's `to_be_added` is never part of the template that bead was mined on.
- `to_be_added` enters cmempoold if and only if the candidate is a valid bead,
  and counts only for the bead's descendants.
- `fee_total_sats` is the total fee of the transactions in the bead's template.
- State is scoped to one Bitcoin block (`prev_blockhash`) and starts empty.

**Tags**: **[live]** exists in code · **[gap]** not in code yet, done by hand in
this example.

---

## Setup

| | |
|---|---|
| Nodes | `P` runs the miner. `N` receives beads from `P` over p2p and validates them. |
| Bitcoin tip | `H`. Every bead below has `prev_blockhash = H`. Subsidy at this height: 50 BTC. |
| Braid on `N` | Genesis bead `G`, mined on an earlier block, so it carries no state into this epoch. |
| Miner's bitcoind mempool | `tx1` fee 2,000 · `tx2` fee 1,500 · `tx3` fee 900 |
| Notation | `K{…}` is the `StateKey`: the hash of the sorted txids in the set. |

Four pieces of state are tracked. Each step shows them before and after, and
marks the ones that step changed.

| State | Lives on | What it is |
|---|---|---|
| **bitcoind selection** | `P` | What the miner picks from its ordinary mempool to propose in `to_be_added`. |
| **cmempoold** | `N` | The committed mempool `N` builds templates from. |
| **Cache** | `N` | `BeadValidator`'s template snapshots, keyed by `(H, StateKey)`. |
| **Braid** | `N` | The beads `N` holds, and its tips. |

---

## Step 0 — New Bitcoin block `H`

cmempoold is empty, so it issues an empty template `T0`. `N` snapshots it
(**[live]** `record_template_snapshot`, `lib.rs`).

| State | Before | After | |
|---|---|---|---|
| bitcoind selection | none | none | |
| cmempoold | `{}` | `{}` | |
| Cache | empty | `K{}` → `T0`: txs `[]`, fee 0, branch `[]` | **changed** |
| Braid | `G`, tips `{G}` | `G`, tips `{G}` | |

## Step 1 — `P` mines bead `A`

The miner hashes on `T0`. From its own bitcoind it picks `tx1` and `tx2` to
propose (**[gap]** both producers currently leave `to_be_added` empty).

Bead `A` as built:

| Field | Value |
|---|---|
| `parents` | `[G]` |
| `committed_txs` | `[]` (the `T0` template) |
| `fee_total_sats` | 0 |
| `coinbase_transaction` | pays at most 50 BTC |
| `block_header.merkle_root` | the coinbase txid (the branch is empty) |
| `to_be_added` | `[tx1, tx2]` |

Nothing on `N` changes yet.

| State | Before | After | |
|---|---|---|---|
| bitcoind selection | none | `tx1`, `tx2` | **changed** |
| cmempoold | `{}` | `{}` | |
| Cache | `K{}` → `T0` | `K{}` → `T0` | |
| Braid | `G`, tips `{G}` | `G`, tips `{G}` | |

## Step 2 — `N` receives `A` over p2p

1. **Decode** **[live]**: `to_be_added` has at most 5 entries and no duplicate
   txids (`committed_metadata/mod.rs`).
2. **Extend the braid** **[live]**: `G` is known, so `A` is added
   (`Braid::extend`). **[gap]** no proof-of-work check happens here.
3. **Derive `A`'s state** **[live]** (`EpochState::state_key`): `A`'s only
   parent `G` is on another Bitcoin block, so no parent contributes.
   State = `{}`, key = `K{}`.
4. **Cache lookup** **[live]**: `(H, K{})` hits `T0`.
5. **Checks against `T0`** **[live]** (`check_against_template`):

   | Check | Result |
   |---|---|
   | `committed_txs` is the derived state `{}` | pass |
   | coinbase is a coinbase transaction | pass |
   | coinbase txid folded up `T0`'s branch equals the header merkle root | pass |
   | `fee_total_sats` 0 equals `T0`'s fee 0 | pass |
   | coinbase outputs ≤ 50 BTC + 0 | pass |

   Verdict: **`Verified { fee_sats: 0 }`**, persisted as `verified_fee_sats`.
6. **`A` is a valid bead, so its proposals enter cmempoold** **[gap]** (no
   add-transaction IPC call exists). cmempoold now holds `tx1`, `tx2` and issues
   template `T1`, which `N` snapshots.

| State | Before | After | |
|---|---|---|---|
| bitcoind selection | `tx1`, `tx2` | `tx1`, `tx2` | |
| cmempoold | `{}` | `{tx1, tx2}` | **changed** |
| Cache | `K{}` → `T0` | `K{}` → `T0` · `K{tx1,tx2}` → `T1`: fee 3,500, branch `[tx1, hash(tx2‖tx2)]` | **changed** |
| Braid | `G`, tips `{G}` | `G ← A`, tips `{A}` | **changed** |

`A`'s own `tx1` and `tx2` earned it no fee: they were not in its template. They
count from its children onward.

## Step 3 — `P` mines bead `B`

`P`'s cmempoold followed the same rule, so it also holds `{tx1, tx2}` and the
miner hashes on the same `T1`. From its bitcoind it picks the one transaction
the committed mempool does not hold yet.

Bead `B` as built:

| Field | Value |
|---|---|
| `parents` | `[A]` |
| `committed_txs` | `[tx1, tx2]` (the `T1` template) |
| `fee_total_sats` | 3,500 |
| `coinbase_transaction` | pays at most 50 BTC + 3,500 sats |
| `block_header.merkle_root` | coinbase txid folded up `[tx1, hash(tx2‖tx2)]` |
| `to_be_added` | `[tx3]` |

| State | Before | After | |
|---|---|---|---|
| bitcoind selection | `tx1`, `tx2` | `tx3` | **changed** |
| cmempoold | `{tx1, tx2}` | `{tx1, tx2}` | |
| Cache | `T0`, `T1` | `T0`, `T1` | |
| Braid | `G ← A`, tips `{A}` | `G ← A`, tips `{A}` | |

## Step 4 — `N` receives `B` over p2p

1. **Decode** and **extend** as in step 2. `B` is added under `A`.
2. **Derive `B`'s state**: parent `A` is on block `H`, so

   ```
   state(B) = state(A) ∪ to_be_added(A) = {} ∪ {tx1, tx2} = {tx1, tx2}
   ```

   Stored as a bitset over the epoch's transaction list (`tx1` = bit 0, `tx2` =
   bit 1). Key = `K{tx1,tx2}`.
3. **Cache lookup**: `(H, K{tx1,tx2})` hits `T1`.
4. **Checks against `T1`**:

   | Check | Result |
   |---|---|
   | `committed_txs` `[tx1, tx2]` is the derived state | pass |
   | coinbase is a coinbase transaction | pass |
   | coinbase txid folded up `T1`'s branch equals the header merkle root | pass |
   | `fee_total_sats` 3,500 equals `T1`'s fee 3,500 | pass |
   | coinbase outputs ≤ 50 BTC + 3,500 | pass |

   Verdict: **`Verified { fee_sats: 3500 }`**.
5. **`B` is a valid bead**, so `tx3` enters cmempoold, which issues `T2`.

| State | Before | After | |
|---|---|---|---|
| bitcoind selection | `tx3` | `tx3` | |
| cmempoold | `{tx1, tx2}` | `{tx1, tx2, tx3}` | **changed** |
| Cache | `T0`, `T1` | `T0`, `T1` · `K{tx1,tx2,tx3}` → `T2`: fee 4,400 | **changed** |
| Braid | `G ← A`, tips `{A}` | `G ← A ← B`, tips `{B}` | **changed** |

---

## Result

| Bead | State derived from ancestors | Template hit | Claimed fee | Verdict | `F_i` |
|---|---|---|---|---|---|
| `A` | `{}` | `T0` | 0 | `Verified` | 0 |
| `B` | `{tx1, tx2}` | `T1` | 3,500 | `Verified` | 3,500 |

A child of `B` would derive `{tx1, tx2, tx3}`, hit `T2`, and be credited 4,400.

