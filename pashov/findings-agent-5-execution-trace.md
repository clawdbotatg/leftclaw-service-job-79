# Pashov Agent-5 — Execution Trace Findings (full)

Target: DERC20 (cyb3rwr3n at 0x26E6e2E7a9289B6485c53Cd498dE510d3a8c8ba3)
Methodology: Concrete value traces from entry to impact across function and transaction boundaries.

---

```
FINDING | contract: DERC20 | function: burn | bug_class: state-init-bricked-function | group_key: DERC20 | burn | state-init-bricked-function
path: deployer → constructor (pool defaults to address(0), isPoolUnlocked=false) → owner.burn(amount) → _burn(owner, amount) → ERC20._update(owner, address(0), amount) → DERC20._update override checks `to == pool && !isPoolUnlocked` → revert PoolLocked
input: any owner-initiated `burn(amount)` call before `lockPool(non-zero)` has ever been invoked, OR after owner calls `lockPool(address(0))`
assumption: the override `if (to == pool && isPoolUnlocked == false) revert PoolLocked()` assumes `pool` is always a real LP address; storage default `address(0)` violates this and collides with the burn sentinel
proof: After deployment, `pool = address(0)` (default) and `isPoolUnlocked = false` (default). `_burn` calls `_update(owner, address(0), value)`. The DERC20 override evaluates `to == pool` as `address(0) == address(0)` = true, `isPoolUnlocked == false` = true, so it reverts `PoolLocked()` even though no pool has been configured. Owner cannot call `burn()` until `lockPool(real_addr)` is called or `unlockPool()` is called. Owner can also re-trigger this trap by calling `lockPool(address(0))` later.
description: `burn()` reverts in the post-deploy initial state (and any time `pool == address(0)` while locked) because the pool-lock check collides with the burn sentinel `to == address(0)`.
fix: In `_update`, also check `to != address(0)`: `if (to != address(0) && to == pool && !isPoolUnlocked) revert PoolLocked();` and/or validate `pool_ != address(0)` in `lockPool`.
```

```
FINDING | contract: DERC20 | function: updateMintRate | bug_class: setter-dos-when-rate-zero | group_key: DERC20 | updateMintRate | setter-dos-when-rate-zero
path: owner sets `yearlyMintRate = 0` (allowed: only `<=` MAX is checked) → later owner calls `updateMintRate(newRate)` with `block.timestamp > lastMintTimestamp` → branch invokes `mintInflation()` → `partialYearMint = supply * 0 * dt / (1e18 * 365 days) = 0` → `mintableAmount == 0` → revert `NoMintableAmount` → entire `updateMintRate` reverts
input: owner-supplied `newMintRate` (any value) when current `yearlyMintRate == 0` and `block.timestamp != lastMintTimestamp`
assumption: `updateMintRate` assumes calling `mintInflation()` first is always safe; in fact `mintInflation()` reverts whenever the current (old) rate makes the computed amount zero
proof: After construction with `yearlyMintRate_=0` (constructor allows since `0 <= MAX_YEARLY_MINT_RATE_WAD`), `unlockPool()` sets `currentYearStart = lastMintTimestamp = T0`. At T0+1s, owner calls `updateMintRate(0.02e18)`. Condition `currentYearStart != 0 && (block.timestamp - lastMintTimestamp) != 0` → `1 != 0` true → calls `mintInflation()`. Inside `mintInflation`: while-loop skipped (block.timestamp not > currentYearStart_+365days). Partial: `partialYearMint = (supply * 0 * 1) / (1e18 * 31536000) = 0`. `mintableAmount = 0`. `require(mintableAmount > 0, NoMintableAmount())` reverts. `updateMintRate` therefore reverts; owner cannot raise the rate from 0 except in the same exact second as the last mint.
description: When the yearly mint rate is currently zero, `updateMintRate` becomes permanently DoS'd because the embedded `mintInflation()` call reverts on `NoMintableAmount`.
fix: Gate the call on the current rate being non-zero (`if (yearlyMintRate != 0 && currentYearStart != 0 && block.timestamp - lastMintTimestamp != 0) mintInflation();`), or make `mintInflation()` tolerant when invoked internally (return early when accrual is 0 and still bump `lastMintTimestamp`).
```

```
FINDING | contract: DERC20 | function: unlockPool | bug_class: idempotency-resets-accrued-state | group_key: DERC20 | unlockPool | idempotency-resets-accrued-state
path: owner.unlockPool() at T1 → `isPoolUnlocked = true; currentYearStart = lastMintTimestamp = T1` → time passes, inflation accrues → owner.unlockPool() again at T2 → `currentYearStart = lastMintTimestamp = T2` → all accrued mintable amount between T1 and T2 silently discarded
input: owner triggering `unlockPool()` a second (or subsequent) time
assumption: `unlockPool` assumes it is only ever called once (state transition lock→unlock); there is no `require(!isPoolUnlocked)` guard
proof: First `unlockPool()` at T1: `currentYearStart = lastMintTimestamp = T1`. At T1+180 days, owner has not yet called `mintInflation`. Pending mint = `supply * yearlyMintRate * 15552000 / (1e18 * 31536000)` (non-zero). Owner calls `unlockPool()` again at T1+180 days: both `currentYearStart` and `lastMintTimestamp` reset to T1+180. The next `mintInflation` call computes from the new `lastMintTimestamp`; the 180-day accrual is gone. Holders relying on a fixed yearly inflation budget see those inflation rights silently erased; owner can re-trigger indefinitely.
description: `unlockPool` lacks an "already unlocked" guard, so each call resets the inflation timestamps and erases pending inflation accrual.
fix: Add `require(!isPoolUnlocked, AlreadyUnlocked());` so the function only transitions locked→unlocked once.
```

```
FINDING | contract: DERC20 | function: allowance | bug_class: approval-irrevocable | group_key: DERC20 | allowance | approval-irrevocable
path: user.approve(PERMIT_2, X) updates `_allowances[user][PERMIT_2]` (storage) → user.approve(PERMIT_2, 0) tries to revoke → storage write succeeds → any read of `allowance(user, PERMIT_2)` short-circuits to `type(uint256).max` because of the override → PERMIT_2 (or anything passing a Permit2 signature) can still call `transferFrom(user, ..., user_balance)`
input: any holder attempting to revoke Permit2 allowance via `approve(PERMIT_2, 0)`
assumption: ERC20 users assume `approve(spender, 0)` revokes; the override breaks this universally accepted invariant
proof: `allowance(owner, spender)` short-circuits with `if (spender == PERMIT_2) return type(uint256).max;` BEFORE consulting `super.allowance`. OZ `_spendAllowance(owner, spender, value)` (ERC20.sol line 305) calls `allowance(owner, spender)` (the public overridden version), so `currentAllowance == type(uint256).max` → branch `if (currentAllowance != type(uint256).max)` is skipped → no allowance check, no decrement. Therefore: (1) every holder permanently grants infinite allowance to PERMIT_2 with no opt-in and no opt-out; (2) once a Permit2 signature is leaked or a malicious approval signed, the user has no on-chain way to revoke at the token layer.
description: The PERMIT_2 short-circuit in `allowance()` makes Permit2 a non-revocable, infinite spender for every holder, breaking the standard `approve(spender, 0)` revocation invariant and removing user agency.
fix: Remove the override entirely (let users opt in via standard `approve(PERMIT_2, max)`), or consult `super.allowance` first and only return `type(uint256).max` when no explicit zero has been written.
```

```
FINDING | contract: DERC20 | function: lockPool | bug_class: arbitrary-recipient-block | group_key: DERC20 | lockPool | arbitrary-recipient-block
path: pool currently unlocked → owner.lockPool(victim_address) → `pool = victim_address; isPoolUnlocked = false` → any subsequent transfer with `to == victim_address` reverts `PoolLocked` until owner calls `unlockPool` again
input: owner-supplied `pool_` argument; not validated
assumption: `lockPool` assumes the address passed is the legitimate Uniswap LP pool; the function does not verify this; the pool gate then becomes a tool to surgically block transfers to *any* address
proof: `lockPool(address pool_) external onlyOwner { pool = pool_; isPoolUnlocked = false; }` — no validation. After token launch (isPoolUnlocked=true), owner calls `lockPool(victimEOA)`. Now `pool = victimEOA` and `isPoolUnlocked = false`. Anyone calling `transfer(victimEOA, x)` enters `_update(from, victimEOA, x)`, which evaluates `to == pool && isPoolUnlocked == false` → reverts `PoolLocked`. Victim cannot receive tokens (e.g., to claim airdrops, repay debt, accept transfers from others) until owner calls `unlockPool()`.
description: `lockPool` accepts any address with no validation, allowing the owner to convert the pool-lock check into a targeted transfer-block against arbitrary recipients post-launch.
fix: Disallow re-targeting after first unlock (make `pool` settable only while `!isPoolUnlocked` and only once, or restrict `lockPool` to pre-launch with a one-shot guard).
```

---

```
LEAD | contract: DERC20 | function: mintInflation | bug_class: precision-loss-rounding | group_key: DERC20 | mintInflation | precision-loss-rounding
code_smells: `partialYearMint = (supply * yearlyMintRate * dt) / (1 ether * 365 days)` — for small supplies and low rates the numerator can be < denominator, producing 0; combined with `require(mintableAmount > 0, NoMintableAmount())`, callers can't always advance the timestamp.
description: Rounded-down division combined with the `NoMintableAmount` revert can DoS the inflation timestamp advance for small-supply / low-rate tokens; cyb3rwr3n likely uses a large supply so the impact here is limited; recorded as LEAD because it shares root cause with the updateMintRate DoS FINDING.
```

```
LEAD | contract: DERC20 | function: hasVestingStarted | bug_class: dead-code-modifier | group_key: DERC20 | hasVestingStarted | dead-code-modifier
code_smells: `modifier hasVestingStarted() { require(vestingStart > 0, VestingNotStartedYet()); _; }` is applied to `release()`. `vestingStart` is unconditionally set to `block.timestamp` in the constructor (always > 0 on any live chain). The require can never fail; `VestingNotStartedYet` is unreachable.
description: The vesting-start modifier is dead code; harmless but indicates the original design intent (delayed vesting start) was lost.
```

```
LEAD | contract: DERC20 | function: release | bug_class: stuck-tokens-no-rescue | group_key: DERC20 | release | stuck-tokens-no-rescue
code_smells: Constructor mints `vestedTokens` to `address(this)`. `release()` is the only outflow path. Tokens accidentally sent to the contract address afterwards, plus any vested allocation an unclaimed recipient never withdraws (lost key), are permanently locked. No admin rescue function.
description: Tokens accidentally sent to `address(this)` and unclaimed vested allocations are permanently locked because the contract has no escape hatch.
```

```
LEAD | contract: DERC20 | function: constructor | bug_class: missing-input-validation | group_key: DERC20 | constructor | missing-input-validation
code_smells: Constructor does not validate (a) `vestingDuration_ > 0` (only avoided by an if/else branch in `computeAvailableVestedAmount`), (b) `recipient != address(0)` (would revert in `_mint` after vesting work), (c) duplicate addresses in `recipients_` (silently summed), (d) `amounts_[i] != 0` (no-op vesting records accepted).
description: Several constructor inputs lack sanity checks; not directly exploitable but each silently accepts an obviously-broken configuration.
```

```
LEAD | contract: DERC20 | function: updateMintRate | bug_class: stale-rate-applied-to-pending-mint | group_key: DERC20 | updateMintRate | stale-rate-applied-to-pending-mint
code_smells: `updateMintRate` calls `mintInflation()` BEFORE updating `yearlyMintRate`, so pending inflation is settled at the OLD rate, and the new rate applies only to future accrual. Inside `mintInflation`, the per-year loop also uses the old `yearlyMintRate_` snapshot for ALL outstanding full years. If the owner waits >1 year between updates, every backfilled yearly bucket is credited at the old rate. Unclear if intentional.
description: `updateMintRate` settles all pending inflation (potentially multiple years) at the old rate before switching; may not match intended economic semantics.
```

---

## Summary

Five FINDINGs and five LEADs from execution-trace analysis. Highest impact: (1) `burn()` is bricked in the post-deploy initial state because the pool-lock check `to == pool` collides with the burn sentinel `to == address(0)` while `pool == address(0)`; (2) `updateMintRate` becomes permanently DoS'd whenever the current rate is 0 because it embeds a `mintInflation()` call that reverts on zero accrual. Other FINDINGs: idempotent `unlockPool()` silently resetting the inflation accrual timer, the PERMIT_2 allowance override making that spender both auto-approved and unrevocable (breaks the standard `approve(spender, 0)` invariant), and `lockPool`'s missing input validation enabling the owner to repoint the gate at any address.
