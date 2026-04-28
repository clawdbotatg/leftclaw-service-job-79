# Agent-6 (Invariant) — DERC20 Findings

## Invariant Map

1. **Conservation:** `sum(getVestingDataOf[r].totalAmount) == vestedTotalAmount == initial balance of address(this)`.
2. **Vest cap (per-recipient):** at all times `releasedAmount[r] <= totalAmount[r]`.
3. **Vest cap (vs. real time):** at all times `releasedAmount[r] <= totalAmount[r] * min(elapsed, vestingDuration) / vestingDuration`.
4. **Pre-mint cap:** `vestedTotalAmount <= initialSupply * 0.10` AND `vestedTotalAmount < initialSupply`.
5. **Per-recipient pre-mint cap:** `totalAmount[r] <= initialSupply * 0.10` for every `r`.
6. **Yearly inflation cap:** in any rolling 365-day window, `mintInflation()` mints `<= 2% * supply` (compounding semantics).
7. **Yearly mint rate cap:** `yearlyMintRate <= 0.02e18` (`MAX_YEARLY_MINT_RATE_WAD`).
8. **Pool-lock invariant:** while `isPoolUnlocked == false`, no transfer can deliver tokens to `pool`.
9. **`mintInflation` time monotonicity:** `lastMintTimestamp` and `currentYearStart` only increase; window math never double-counts.
10. **ERC20-Votes coupling:** `getVotes(delegate) == sum(balanceOf(a) for a where delegates[a] == delegate)` after the next checkpoint.
11. **Inflation-clock coupling:** any change to `yearlyMintRate` must first crystallize accrued inflation at the OLD rate (`updateMintRate` promises this).

---

## Findings

```
FINDING | contract: DERC20 | function: lockPool | bug_class: arbitrary-address-freeze | group_key: DERC20 | lockPool | arbitrary-address-freeze
invariant: pool-lock invariant — `pool` is meant to be the Uniswap V4 pool address, lock prevents tokens from being seeded there before graduation
violation_path: owner → lockPool(victim) → any user transfer to `victim` reverts with PoolLocked
proof: `_update` only checks `to == pool && !isPoolUnlocked`. `lockPool(address)` is `onlyOwner` and has zero validation: `pool = pool_; isPoolUnlocked = false;`. After graduation (`unlockPool` called once, isPoolUnlocked = true), the owner can still call `lockPool(victimEOA)` which sets isPoolUnlocked back to false AND reassigns `pool` to any address. From that point every `transfer(_, victimEOA)` and every `transferFrom(_, victimEOA)` reverts in `_update` until `unlockPool()` is called again. Owner can rotate this freeze across as many addresses as desired.
path: owner → lockPool(arbitraryAddress) → ERC20._update(_, arbitraryAddress, _) → revert PoolLocked
description: lockPool can be invoked at any time with any address (including post-graduation), giving the owner an unbounded transfer-to-X freeze switch over individual users.
fix: make lockPool callable at most once (e.g. `require(pool == address(0))`) and/or restrict `pool_` to a known PoolManager-derived address. Once `isPoolUnlocked == true`, do not allow re-locking.
```

```
FINDING | contract: DERC20 | function: burn | bug_class: pool-lock-collision-with-zero-address | group_key: DERC20 | burn | pool-lock-collision
invariant: pool-lock invariant must not interfere with non-pool transfer destinations (in particular, address(0) burns)
violation_path: deploy → owner → burn(any) → revert PoolLocked
proof: After construction, `pool == address(0)` (default uninitialized) and `isPoolUnlocked == false`. `burn(amount)` calls `_burn(owner(), amount)` which calls `_update(owner, address(0), amount)`. The `_update` override evaluates `to == pool` as `address(0) == address(0)` → true, `isPoolUnlocked == false` → true, revert PoolLocked. This blocks burn until the owner calls `lockPool(nonZero)` or `unlockPool()`.
path: owner → burn(amount) → _burn → _update(owner, 0, amount) → to==pool==address(0) && !isPoolUnlocked → revert
description: Until the owner calls lockPool(nonZeroAddress) or unlockPool(), burn() is bricked because the burn-target zero address coincides with the default `pool` value.
fix: in _update, replace `if (to == pool && !isPoolUnlocked)` with `if (pool != address(0) && to == pool && !isPoolUnlocked)`, OR set `pool` to a non-zero sentinel in the constructor.
```

```
FINDING | contract: DERC20 | function: unlockPool | bug_class: state-coupling-missing-mintInflation | group_key: DERC20 | unlockPool | inflation-state-reset
invariant: inflation-clock coupling — any reset of (currentYearStart, lastMintTimestamp) must first crystallize already-accrued inflation
violation_path: unlockPool → re-lockPool → wait → unlockPool again → previously accrued inflation is silently discarded
proof: unlockPool unconditionally writes `currentYearStart = lastMintTimestamp = block.timestamp` without first calling `mintInflation()`. After the first unlockPool, currentYearStart != 0 so mintInflation() is enabled. Suppose owner unlocks at T0 (currentYearStart=lastMintTimestamp=T0). At T1 = T0 + 100 days nobody has called mintInflation yet. Owner then calls lockPool(other) — does not touch the timestamps. At T2 = T1 + 50 days owner calls unlockPool again — this overwrites currentYearStart and lastMintTimestamp to T2, deleting the 150 days of inflation that should have been mintable to the owner. The state transition violates the contract's own promise (made explicit in `updateMintRate` which DOES call mintInflation before mutating state).
path: owner → unlockPool() (already-unlocked path) → currentYearStart/lastMintTimestamp overwritten → next mintInflation under-mints
description: unlockPool overwrites the inflation timestamps without first crystallizing accrued inflation, silently burning up to ~365 days of pending owner-mint allowance every time the owner cycles lock/unlock.
fix: in unlockPool, before overwriting timestamps, call `if (currentYearStart != 0 && block.timestamp > lastMintTimestamp) mintInflation();` mirroring the pattern in updateMintRate. Better: make unlockPool a one-shot function (require currentYearStart == 0).
```

```
FINDING | contract: DERC20 | function: mintInflation | bug_class: dust-checkpoint-bloat-griefing | group_key: DERC20 | mintInflation | dust-griefing
invariant: ERC20-Votes checkpoints should not be writable by unrelated parties on the owner's account
violation_path: griefer → mintInflation() every block forever → owner accrues a tiny mint and a Trace208 checkpoint (and DelegateVotesChanged event) per call
proof: mintInflation is permissionless. After unlockPool, every block where `block.timestamp > lastMintTimestamp` produces a non-zero `partialYearMint = supply * yearlyMintRate * 1 / (1e18 * 365 days)`. For a 1B-token supply at 2% rate that is ~6.3e8 wei per second; the require(mintableAmount > 0) passes, mint goes to owner, lastMintTimestamp is bumped one second. Each call writes a Trace208 checkpoint to `_totalCheckpoints` and (if owner is self-delegated) to the owner's delegate checkpoint trace. Griefer pays ~30k gas per call; owner pays nothing but accrues unbounded checkpoint history that any indexer / governance lookup must traverse.
path: external caller → mintInflation() → super._update(0, owner, dust) → _transferVotingUnits writes checkpoint
description: Permissionless mintInflation lets any actor spam 1-second-resolution mints to the owner, bloating ERC20Votes checkpoint storage and event logs cheaply forever.
fix: gate mintInflation on a minimum elapsed window (`require(block.timestamp - lastMintTimestamp >= 1 hours, ...)`) or restrict it to onlyOwner.
```

```
FINDING | contract: DERC20 | function: allowance | bug_class: permit2-implicit-infinite-allowance | group_key: DERC20 | allowance | permit2-trust
invariant: ERC20 allowance should reflect explicit user grants; transferFrom should fail unless owner has approved
violation_path: holder onboards → does NOT call approve(PERMIT2, _) → Permit2.permitTransferFrom with a forged or coerced signature → DERC20.transferFrom(holder, _, balance) succeeds
proof: `allowance(owner, spender)` returns `type(uint256).max` when `spender == 0x000000000022D473030F116dDEE9F6B43aC78BA3`. ERC20.transferFrom calls `_spendAllowance(owner, spender, value)` which calls `allowance(owner, spender)`; when msg.sender == PERMIT_2 it returns max, no allowance is consumed, transfer proceeds. Permit2 itself enforces signed permits (or its own internal allowance store) before forwarding; a non-malicious Permit2 is safe. But (a) any vulnerability in Permit2 exposes every DERC20 holder up to their full balance; (b) holders see no Permit2 approval on chain explorers / wallets and cannot revoke via the standard `approve(PERMIT2, 0)` flow because allowance() ignores storage entirely.
path: holder → (no approve) → Permit2.permitTransferFrom(sig, holder, recipient, amount) → DERC20.transferFrom passes _spendAllowance → tokens move
description: The allowance() override grants Permit2 unconditional max allowance on every holder, breaking the ERC20 invariant that allowance reflects explicit grants and making revocation impossible.
fix: documented Doppler design — none required at the contract level. NatSpec should warn integrators / wallets that Permit2 cannot be revoked.
```

---

## LEADs

```
LEAD | contract: DERC20 | function: constructor | bug_class: vesting-recipient-validation | group_key: DERC20 | constructor | recipient-validation
code_smells: recipients_[i] is not validated. recipients_[i] == address(this) → vested allocation locked forever (address(this) cannot call release() externally). recipients_[i] == address(0) → same outcome (msg.sender is never address(0)). If recipients_[i] later equals the pool the owner picks, release() reverts in _update while pool is locked.
description: Vesting recipients are not sanity-checked, so misconfigured deployments silently strand pre-mints. Self-harm-only with no upside to attacker.
```

```
LEAD | contract: DERC20 | function: computeAvailableVestedAmount | bug_class: division-by-zero-config | group_key: DERC20 | computeAvailableVestedAmount | div-by-zero
code_smells: If vestingDuration_ == 0 at construction, the if-branch's `block.timestamp < vestingStart + 0` is false at deploy block (eq) and after (gt), so the else-branch returns totalAmount with no division. Currently safe but no constructor `require(vestingDuration_ > 0)` — one branch refactor away from div-by-zero DoS on every release().
description: Implicit reliance on branch ordering avoids divide-by-zero; brittle.
```

```
LEAD | contract: DERC20 | function: mintInflation | bug_class: compounding-vs-stated-cap | group_key: DERC20 | mintInflation | compounding-semantics
code_smells: The while-loop adds `yearMint` to `supply` inside each iteration before computing the next year, so 5 lazy years = ~10.4% inflation, not 10%. The partial-year branch does NOT compound (uses `supply` from the last loop iteration). So total mint depends on call cadence: same elapsed time can produce different totals depending on how often mintInflation is invoked between intervals.
description: mintInflation produces different total mint amounts depending on call cadence, violating the implicit invariant that elapsed-time → mintable-amount is a pure function.
```

```
LEAD | contract: DERC20 | function: _update | bug_class: pool-collision-with-vesting-recipient | group_key: DERC20 | release | pool-collision-recipient
code_smells: If a pre-mint recipient address coincides with the pool address the owner later sets via lockPool, that recipient's release() reverts in _update until isPoolUnlocked == true. lockPool is set after deployment so recipients have no advance signal.
description: lockPool can collide with a pre-existing vesting recipient address, blocking that recipient's release() until pool is unlocked.
```

```
LEAD | contract: DERC20 | function: _ | bug_class: hasVestingStarted-dead-code | group_key: DERC20 | hasVestingStarted | dead-modifier
code_smells: vestingStart = block.timestamp at construction; the `hasVestingStarted` modifier requires `vestingStart > 0`. block.timestamp is never zero in production EVM, so the modifier is unconditional. Either vestigial code or design intent (delayed-start vesting) was lost in implementation.
description: hasVestingStarted modifier is effectively dead code; vesting always starts at deploy time.
```

```
LEAD | contract: DERC20 | function: updateMintRate | bug_class: bricked-by-truncation | group_key: DERC20 | updateMintRate | mint-truncation-revert
code_smells: updateMintRate calls mintInflation when `(block.timestamp - lastMintTimestamp) != 0`. If `supply * yearlyMintRate * delta < 1e18 * 365 days`, partialYearMint truncates to 0 and mintInflation reverts NoMintableAmount, which propagates up and bricks the rate change. Affects low-supply / short-elapsed-time scenarios.
description: updateMintRate can revert via the embedded mintInflation when truncation produces zero accrual; rate change requires meaningful elapsed time.
fix: in updateMintRate, swallow NoMintableAmount or call an internal `_mintInflationIfPositive` variant that returns silently when mintableAmount == 0.
```

```
LEAD | contract: DERC20 | function: release | bug_class: rounding-against-recipient | group_key: DERC20 | release | rounding-direction
code_smells: computeAvailableVestedAmount uses `totalAmount * elapsed / vestingDuration` — multiplication first, floor division. Recipients who release frequently lose up to 1 wei per call vs. recipients who release once at the end. Standard truncation, dust-only.
description: Per-call truncation slightly favors the contract over recipients across many small releases.
```

```
LEAD | contract: DERC20 | function: _update | bug_class: votes-checkpoint-bloat | group_key: DERC20 | _update | checkpoint-bloat
code_smells: Combined with permissionless mintInflation grief above, an attacker can cause unbounded Trace208 checkpoint accumulation against any self-delegated address (the owner post-mintInflation, or any user who delegates to themselves).
description: ERC20Votes checkpoints can be spammed via permissionless mintInflation + self-delegation; cosmetic, no fund loss.
```

```
LEAD | contract: DERC20 | function: mintInflation | bug_class: stale-yearlyMintRate-in-loop | group_key: DERC20 | mintInflation | stale-rate
code_smells: yearlyMintRate_ is captured ONCE before the while-loop and applied to every iteration. Currently safe because updateMintRate's pre-call mintInflation crystallizes the old rate before the storage write. The dependency between updateMintRate and mintInflation is delicate; if either changes the new rate could retroactively apply to elapsed pre-change time.
description: updateMintRate's correctness depends on its embedded mintInflation call; safe today, brittle if refactored.
```
