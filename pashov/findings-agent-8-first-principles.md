# Pashov Agent-8 — First-Principles Findings (full)

## Summary

Re-derived deployer intent (capped 2%/year inflation gated on pool unlock, one-time pre-mint vesting, pool-lock guard fencing the LP) and traced where the code violates that intent. 5 FINDINGs and 6 LEADs.

---

```
FINDING | contract: DERC20 | function: _update | bug_class: pool-guard-conflates-zero-with-burn | group_key: DERC20 | _update | pool-guard-conflates-zero-with-burn
path: deploy → owner calls `burn(amount)` BEFORE `lockPool` is ever called → `_update(owner, address(0), value)` → guard sees `to == pool == address(0)` and `isPoolUnlocked == false` → revert `PoolLocked()`
proof: `pool` defaults to `address(0)` and `isPoolUnlocked` defaults to false. `burn(x)` → `_burn(owner(), x)` → `_update(owner(), address(0), x)`. Override checks `if (to == pool && !isPoolUnlocked)` = `address(0) == address(0) && true` → revert. Owner cannot burn until they call `lockPool(<non-zero>)` first; calling `lockPool(address(0))` re-breaks burns.
description: Pool-lock guard treats default-zero `pool` slot identically to burn destination, so all burns revert until owner sets a non-zero pool.
fix: `if (pool != address(0) && to == pool && !isPoolUnlocked) revert PoolLocked();` or skip when `to == address(0)`.
assumption: pool guard's `to == pool` check identifies the LP pool address.
violation: with default `pool == 0`, the guard misclassifies every burn (to `address(0)`) as a transfer-into-pool.
```

```
FINDING | contract: DERC20 | function: lockPool | bug_class: arbitrary-address-freeze | group_key: DERC20 | lockPool | arbitrary-address-freeze
path: owner calls `lockPool(victim)` for any address → `pool = victim; isPoolUnlocked = false` → every `_transfer(_, victim, _)` reverts with `PoolLocked()`; vesting recipient with `address == victim` cannot `release()` because `_transfer(address(this), msg.sender, amount)` reverts
proof: `lockPool(address pool_)` has no validation and no state guard; it's repeatedly callable, including after `unlockPool`. Setting `pool = victimRecipient` blocks all transfers to that address. Pre-existing vesting recipient can no longer release because the internal `_transfer` reverts on the pool-guard.
description: `lockPool` is a no-validation, repeatedly-callable address setter, weaponizing the pool guard into an arbitrary-address transfer freeze and a vesting-release blocker.
fix: One-shot pool address setter; reject `address(0)` and `address(this)`; separate lock toggle from address mutation.
assumption: pool-lock is a binary toggle on a fixed pool address.
violation: pool address is mutable on every call and can be repointed to any address.
```

```
FINDING | contract: DERC20 | function: unlockPool | bug_class: clock-reset-erases-accrued-inflation | group_key: DERC20 | unlockPool | clock-reset-erases-accrued-inflation
path: owner calls `unlockPool()` after the pool was already unlocked → `currentYearStart = lastMintTimestamp = block.timestamp` clobbers the live clock → all inflation accrued since the prior `lastMintTimestamp` is silently un-mintable
proof: No `if (isPoolUnlocked) ...` guard. T=0 unlock, T=180d unmined ~0.99% inflation accrued, owner calls `unlockPool()` again → both timestamps clobbered to T=180d → next `mintInflation()` computes from T=180d, accrued 180-day window discarded.
description: `unlockPool` has no idempotency guard; any subsequent call destroys all inflation accrued in the open year.
fix: `require(!isPoolUnlocked && currentYearStart == 0, AlreadyUnlocked());`
assumption: `unlockPool` is the one-time launch trigger; inflation clock is monotonic afterward.
violation: function is repeatedly callable and unconditionally clobbers the clock.
```

```
FINDING | contract: DERC20 | function: updateMintRate | bug_class: dos-on-rate-update-when-rounding-floors-to-zero | group_key: DERC20 | updateMintRate | dos-on-rate-update-via-no-mintable-amount
path: owner calls `updateMintRate(newRate)` shortly after a prior mint when `supply × rate × elapsed < 1 ether × 365 days` → inner `mintInflation()` reverts `NoMintableAmount` → entire `updateMintRate` reverts
proof: With `supply=1e18`, `yearlyMintRate=0.02e18`, elapsed=1s: `(1e18 * 0.02e18 * 1) / (1e18 * 365 days) = 0` (integer floor) → `NoMintableAmount` revert. Trigger condition is "any time elapsed" but settlement requires non-zero amount.
description: `updateMintRate` chains into `mintInflation` whenever any time elapsed; `mintInflation` reverts on zero-rounded accrual, DoSing rate updates.
fix: Make zero-amount path a silent return in `mintInflation`, or compute `mintableAmount` inline in `updateMintRate`.
assumption: settling pending inflation before rate change is always safe.
violation: settlement reverts on zero pending; trigger and revert disagree on the boundary.
```

```
FINDING | contract: DERC20 | function: allowance | bug_class: permit2-allowance-cannot-be-revoked | group_key: DERC20 | allowance | permit2-allowance-not-revocable
path: user signs Permit2 perm message → user later calls `approve(PERMIT_2, 0)` to revoke → `super.allowance` updated to 0 BUT override returns `type(uint256).max` regardless → Permit2 still pulls any amount via `transferFrom`
proof: Override: `if (spender == PERMIT_2) return type(uint256).max;` ignores stored allowance. ERC20 `transferFrom` calls `allowance` for the spend check — always passes for Permit2.
description: Always-approved Permit2 override is one-way; users cannot opt out by setting allowance to zero.
fix: Drop the override (Permit2 still works via its own `permit` flow) or `if (spender == PERMIT_2 && super.allowance(owner, spender) != 0) return type(uint256).max;`.
assumption: ERC20 holders can always revoke a spender via `approve(spender, 0)`.
violation: override returns max regardless of stored allowance.
```

---

```
LEAD | contract: DERC20 | function: constructor | bug_class: pre-mint-cap-constants-collide | group_key: DERC20 | constructor | pre-mint-cap-constants-collide
code_smells: `MAX_PRE_MINT_PER_ADDRESS_WAD` and `MAX_TOTAL_PRE_MINT_WAD` are both `0.1 ether (10%)`. Naming suggests per-address should be smaller than total. Per-address cap is dead — total cap binds first whenever there are 2+ recipients near the per-address ceiling.
description: Identical 10% caps make the per-address constant meaningless — likely a copy-paste of the same value rather than the intended distinct caps.
```

```
LEAD | contract: DERC20 | function: release | bug_class: dead-modifier | group_key: DERC20 | release | dead-modifier
code_smells: `hasVestingStarted` requires `vestingStart > 0`, but `vestingStart` is `immutable` set to `block.timestamp` in constructor, always > 0. Modifier and `VestingNotStartedYet` error are unreachable.
description: Dead modifier signals intent mismatch — vesting starts at deployment, not at a later milestone, contradicting the modifier's name.
```

```
LEAD | contract: DERC20 | function: mintInflation | bug_class: permissionless-clock-write | group_key: DERC20 | mintInflation | permissionless-clock-write
code_smells: `mintInflation` is `public` with no auth. Anyone can trigger an owner mint at any time. Per-block calls bloat ERC20Votes checkpoint history on owner's delegate.
description: Permissionless `mintInflation` lets any caller bloat checkpoint storage and time-shape any owner-side receive hooks; surface is unnecessary.
```

```
LEAD | contract: DERC20 | function: constructor | bug_class: vesting-recipient-self-locks-allocation | group_key: DERC20 | constructor | vesting-recipient-self-locks-allocation
code_smells: `recipients_[i] == address(this)` accepted without validation. Contract holds the vested balance, `getVestingDataOf[address(this)].totalAmount > 0`, but `release()` keys off `msg.sender`; the contract cannot effectively call its own external functions. Allocation permanently inaccessible.
description: No validation against `recipients_` containing `address(this)` or future `pool`; creates accounted-but-unrecoverable allocations.
```

```
LEAD | contract: DERC20 | function: unlockPool | bug_class: inflation-can-start-without-pool-being-set | group_key: DERC20 | unlockPool | inflation-can-start-without-pool
code_smells: `unlockPool` does not check `pool != address(0)`. Owner can unlock without ever locking, starting the inflation clock with `pool == address(0)`. Pool guard becomes effectively a no-op and burns work, but the implied "lock → setup → unlock" state machine is not enforced.
description: Inflation can start before any pool is configured, breaking the implied state machine where pool setup gates inflation.
```

```
LEAD | contract: DERC20 | function: mintInflation | bug_class: bricked-after-renounce-ownership | group_key: DERC20 | mintInflation | bricked-after-renounce-ownership
code_smells: `mintInflation` ends `_mint(owner(), mintableAmount)`. After OZ `renounceOwnership()`, `owner() == address(0)`, OZ `_mint` reverts on zero recipient. `mintInflation` permanently reverts; `updateMintRate` also reverts whenever it tries to call `mintInflation` first. Renouncing for "fair launch" silently abandons all inflation.
description: Post-renounce, both `mintInflation` and `updateMintRate` brick — no clean renounce path that doesn't either abandon inflation or lock the rate at its last value.
```
