# Pashov Agent-3 — Access-Control Findings (full)

## Permission Map

| Function | Guard | Effects |
|---|---|---|
| `constructor` | deployer | sets immutables, mints, sets vesting |
| `lockPool(address)` | `onlyOwner` | `pool`, `isPoolUnlocked = false` |
| `unlockPool()` | `onlyOwner` | `isPoolUnlocked = true`, resets `currentYearStart`/`lastMintTimestamp` |
| `mintInflation()` | **public, no guard** | writes `currentYearStart`, `lastMintTimestamp`; mints to `owner()` |
| `burn(uint256)` | `onlyOwner` | burns from `owner()` |
| `updateMintRate(uint256)` | `onlyOwner` | calls `mintInflation()`; sets `yearlyMintRate` |
| `updateTokenURI(string)` | `onlyOwner` | sets `tokenURI` |
| `release()` | `hasVestingStarted` (dead modifier) | sets `releasedAmount`; transfers from `address(this)` |
| `allowance(_, PERMIT_2)` override | view | always returns `type(uint256).max` |
| `_update` | internal | enforces pool-lock |
| inherited `transferOwnership`/`renounceOwnership` | `onlyOwner` | ownership |
| inherited `delegate`/`delegateBySig`/`permit` | self/sig | voting/allowance |

---

## FINDINGs

```
FINDING | contract: DERC20 | function: allowance | bug_class: irrevocable-hardcoded-spender | group_key: DERC20 | allowance | irrevocable-hardcoded-spender
path: any holder → approve(PERMIT_2, 0) → storage updates → allowance(holder, PERMIT_2) override returns type(uint256).max → Permit2 still drains
guard_gap: there is no per-holder opt-out for the hardcoded `PERMIT_2` infinite allowance — `approve()` writes storage but the override `allowance(owner, spender)` ignores storage when `spender == PERMIT_2` and unconditionally returns `type(uint256).max`. The parallel pathway for any other spender obeys storage.
proof: ERC20.sol L305 `_spendAllowance` reads `allowance(owner, spender)` (the public/external override). DERC20.sol L306-309 returns `type(uint256).max` for `spender == PERMIT_2`. So `_spendAllowance` always hits the `type(uint256).max` branch and never decrements. A holder calling `approve(PERMIT_2, 0)` updates storage `_allowances[holder][PERMIT_2] = 0` (via OZ `_approve`), but the next view of `allowance(holder, PERMIT_2)` still returns max. Therefore `transferFrom(holder, attacker, balance)` from PERMIT_2 (or anyone with a Permit2 signature) succeeds even after the holder believes they revoked.
description: Holders cannot revoke the implicit infinite allowance granted to Permit2 because the `allowance` view override unconditionally returns max for spender == PERMIT_2; any compromise or misuse of Permit2's permit flow drains every holder.
fix: Either remove the override and require holders to explicitly approve PERMIT_2, or check storage first and only return max when storage is itself max (let holders revoke by writing 0).
```

```
FINDING | contract: DERC20 | function: mintInflation | bug_class: missing-access-control | group_key: DERC20 | mintInflation | missing-access-control
path: any caller → mintInflation() → require(currentYearStart != 0) passes after unlockPool → lastMintTimestamp/currentYearStart advanced → _mint(owner(), mintableAmount)
guard_gap: `mintInflation()` is `public` with no `onlyOwner`. The parallel admin-only entries `burn`, `updateMintRate`, `updateTokenURI`, `lockPool`, `unlockPool` all carry `onlyOwner`. `updateMintRate`'s comment treats `mintInflation` as an admin operation it triggers internally.
proof: DERC20.sol L197 `function mintInflation() public {`. After owner has called `unlockPool()` once, `currentYearStart != 0` permanently. An attacker can therefore call `mintInflation()` every block. Each call writes `lastMintTimestamp = block.timestamp`. By chunking into many small intervals, the integer-division flooring in `(supply * rate * delta) / (1 ether * 365 days)` drops the rounding remainder per call. Aggregated, owner permanently loses inflation that would have been captured if the call had been made once over a longer interval. Beyond inflation-grief, the attacker dictates the on-chain timing of `_mint(owner(), x)` — any external integration watching `lastMintTimestamp` / mint events is forced onto the attacker's schedule. The mint goes to `owner()` so funds aren't stolen, but state is mutated by an unauthorized caller and inflation accrual can be denied.
description: `mintInflation` lacks access control, letting any caller advance `lastMintTimestamp`/`currentYearStart` on the owner's behalf, griefing inflation by chunking it into rounding-zero intervals and dictating mint timing.
fix: Add `onlyOwner` to `mintInflation()`. `updateMintRate` continues to call it internally (still onlyOwner via that path).
```

---

## LEADs

```
LEAD | contract: DERC20 | function: lockPool | bug_class: pool-retargeting-censorship | group_key: DERC20 | lockPool | pool-retargeting-censorship
code_smells: `lockPool(address pool_)` has no one-time guard and no zero/already-set check. After `unlockPool()`, owner can call `lockPool(arbitraryAddress)` to re-target `pool` to an arbitrary address (a holder's wallet, an exchange hot wallet, even `address(this)`) and simultaneously set `isPoolUnlocked = false`. `_update` then reverts on `to == pool && !isPoolUnlocked`, giving the owner a per-address transfer-DoS primitive.
description: After initial unlock, owner can repeatedly re-lock the pool against an arbitrary address, censoring all transfers to that address. Admin-only but the mechanism (selective censorship of any wallet) is not standard admin behavior. Unverified: whether downstream protocol expects `lockPool` to be a one-time bootstrap call.
```

```
LEAD | contract: DERC20 | function: release | bug_class: dead-modifier | group_key: DERC20 | release | dead-modifier
code_smells: `modifier hasVestingStarted { require(vestingStart > 0, VestingNotStartedYet()); _; }` is dead — constructor unconditionally sets `vestingStart = block.timestamp`, so the check is structurally unreachable. The named error `VestingNotStartedYet` and the modifier suggest a different intent (probably gating until a configurable future start). Permission-shape mismatch suggests the contract was forked from an upstream where vesting could be deferred and the gating was lost.
description: Modifier is dead; release callable from second 0 of deployment with `vestedAmount = 0`, harmless but indicates missing gating. Unverified: whether upstream Doppler design intended a deferred vestingStart that the cyb3rwr3n fork lost.
```

```
LEAD | contract: DERC20 | function: _update | bug_class: pool-default-zero-blocks-burn | group_key: DERC20 | _update | pool-default-zero-blocks-burn
code_smells: At deploy time `pool == address(0)` and `isPoolUnlocked == false`. Override `if (to == pool && !isPoolUnlocked) revert PoolLocked()` matches `to == address(0)` too. Any `_burn` (routes through `_update(_, address(0), _)`) reverts with `PoolLocked` instead. `burn()` is `onlyOwner` so admin self-DoS only, but if owner ever sets `pool = address(0)` via `lockPool(address(0))` while locked, all burns are DoS'd globally.
description: Pool-lock branch double-fires for `to == address(0)`, conflating zero-address/burn path with pool-lock path; `lockPool(address(0))` is a global burn-DoS. Unverified: whether any external integration (e.g., Doppler airlock migrator) calls `_burn` while pool is `address(0)`.
```

```
LEAD | contract: DERC20 | function: unlockPool | bug_class: missing-pool-set-check | group_key: DERC20 | unlockPool | missing-pool-set-check
code_smells: `unlockPool()` doesn't verify `pool` was ever set, doesn't check "already unlocked", and resets `currentYearStart = lastMintTimestamp = block.timestamp` on every call. If owner calls `unlockPool()` before `lockPool()`, state advances into "minting allowed" with no pool actually coordinated. Repeated calls quietly discard accumulated inflation by resetting the year accumulator.
description: `unlockPool()` lacks both an "already unlocked" guard and a `pool != address(0)` precondition; repeated calls erase the yearly-cap accumulator. Unverified: whether the Doppler migrator flow guarantees `lockPool` is called first.
```

```
LEAD | contract: DERC20 | function: constructor | bug_class: missing-recipient-validation | group_key: DERC20 | constructor | missing-recipient-validation
code_smells: `recipient` (gets `initialSupply - vestedTokens`) has no explicit zero-address check; relies on OZ `_mint` reverting. Entries in `recipients_` array have no zero-address check at all — `getVestingDataOf[address(0)].totalAmount` can be set with vested tokens, and `address(0)` can never call `release()`, leaving those tokens permanently stuck in `address(this)`.
description: Constructor doesn't validate `recipients_[i]` for zero address; vested tokens assigned to `address(0)` are permanently stuck. Unverified: whether the deploy harness (Doppler airlock) validates these addresses upstream.
```

```
LEAD | contract: DERC20 | function: renounceOwnership | bug_class: post-renounce-state-locks | group_key: DERC20 | renounceOwnership | post-renounce-state-locks
code_smells: After `renounceOwnership()`, `owner() == address(0)`. Unguarded `mintInflation()` still callable but `_mint(address(0), x)` reverts with `ERC20InvalidReceiver`, so inflation is permanently dead. `burn`, `updateMintRate`, `updateTokenURI`, `lockPool`, `unlockPool` all become unreachable. If renounce happens before `unlockPool()` was ever called, `currentYearStart == 0` permanently, and the pool-lock-default-zero condition combined with the absence of any owner means several state mutations are permanently stuck in undefined orderings.
description: Renouncement interacts poorly with the pool-lock-default-zero state and `mintInflation`'s public access, producing "permanently-stuck" combinations depending on order of renounce vs. `lockPool`/`unlockPool`. Unverified: whether intended deploy flow forbids early renounce.
```

---

## Summary

Mapped the DERC20 permission surface across constructor, six external functions, the inherited `Ownable` set, and the `_update` / `allowance` overrides. Two FINDINGs with concrete proofs: (1) the `allowance(_, PERMIT_2)` override is irrevocable — `_spendAllowance` calls the public override which always returns `type(uint256).max` regardless of holder storage; (2) `mintInflation()` is unguarded `public`, letting any attacker advance `lastMintTimestamp`/`currentYearStart` and force-chunk inflation into integer-division-zero intervals. Six LEADs cover pool re-targeting censorship via `lockPool`, the dead `hasVestingStarted` modifier, the `pool == address(0)` default that conflates pool-lock with burn-to-zero, missing pool-set / already-unlocked checks in `unlockPool`, missing zero-address validation for vesting `recipients_`, and post-renounce stuck-state combinations.
