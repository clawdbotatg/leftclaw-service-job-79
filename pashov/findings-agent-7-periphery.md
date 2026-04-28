# Pashov Agent-7 — Periphery Findings (full)

## Summary

Audited DERC20 (cyb3rwr3n) periphery surfaces — constructor parameters, Permit2 integration, pool address gating, tokenURI/event coverage, and view functions consumed by indexers/UIs. Most impactful issue: `burn()` is bricked in the default post-deploy state because `pool == address(0)` collides with the burn destination, causing `_update` to revert with `PoolLocked` for any burn called before `lockPool` is invoked. Additional findings: missing zero-address check on vesting recipients, absent events on every admin state mutator, and the Permit2 allowance override silently making `approve(PERMIT_2, 0)` revocations ineffective.

## Findings

```
FINDING | contract: DERC20 | function: burn | bug_class: bricked-flow-on-default-state | group_key: DERC20 | burn | bricked-flow-on-default-state
path: deployer constructor → pool=address(0), isPoolUnlocked=false → owner calls burn() → _burn(owner, amount) → _update(owner, address(0), amount) → DERC20._update sees to==pool==address(0) && isPoolUnlocked==false → revert PoolLocked()
proof: After constructor, storage is `pool == 0x00`, `isPoolUnlocked == false`. `burn(amount)` reaches `_update(owner(), address(0), amount)` (OZ ERC20.sol L241-245). DERC20._update L313 evaluates `if (to == pool && isPoolUnlocked == false)` → `address(0) == address(0) && true` → reverts `PoolLocked()` BEFORE OZ's `_update` runs. Only after `lockPool(somePool)` with a non-zero pool_ does `to == pool` become false for `address(0)` destinations and burns work.
description: `burn` reverts with `PoolLocked` for any deployment where `lockPool` has not yet been called, because the default `pool == address(0)` collides with the burn destination `address(0)`.
fix: Gate the pool check on `pool != address(0)`: `if (pool != address(0) && to == pool && !isPoolUnlocked) revert PoolLocked();`.
```

```
FINDING | contract: DERC20 | function: constructor | bug_class: missing-zero-address-check | group_key: DERC20 | constructor | missing-zero-address-check
path: deployer passes recipients_[i] = address(0) with amount > 0 → loop writes getVestingDataOf[address(0)].totalAmount += amount → vested portion gets minted to address(this) → release() requires msg.sender == address(0) which is impossible → tokens permanently locked in contract balance
proof: Constructor lines 154-162 do not validate `recipients_[i] != address(0)`. With `recipients_ = [0x0, alice]`, `amounts_ = [100, 200]`, the contract mints 300 tokens to itself for vesting (line 171). `release()` at L274 reads `getVestingDataOf[msg.sender]`. Since `address(0)` cannot transact, the 100 tokens allocated to it are unreleasable forever, locked in `address(this)` and counted in totalSupply.
description: Constructor accepts `address(0)` as a vesting recipient; the corresponding vested amount is minted to the contract but is permanently irretrievable.
fix: In the constructor loop, require `recipients_[i] != address(0)`.
```

```
FINDING | contract: DERC20 | function: updateTokenURI / lockPool / unlockPool / updateMintRate | bug_class: missing-event-emission | group_key: DERC20 | state-mutators | missing-event-emission
path: indexer or UI subscribes to DERC20 logs to track tokenURI / pool / yearlyMintRate → owner mutates state → no event emitted → off-chain consumers cannot detect change without polling, leading to stale subgraph and frontend state
proof: `updateTokenURI` (L264-268), `lockPool` (L181-186), `unlockPool` (L189-192), `updateMintRate` (L245-258) all mutate public storage with no `emit`. The contract defines zero events of its own beyond what's inherited from ERC20/ERC20Votes/Ownable. None of the inherited events fire for these mutations.
description: All admin state mutators lack event emission, so off-chain integrators have no on-chain log signal for changes to tokenURI, pool, isPoolUnlocked, or yearlyMintRate.
fix: Add events `TokenURIUpdated(string)`, `PoolLocked(address)`, `PoolUnlocked()`, `MintRateUpdated(uint256)` and emit them.
```

```
FINDING | contract: DERC20 | function: allowance | bug_class: irrevocable-approval | group_key: DERC20 | allowance | irrevocable-approval
path: user calls approve(PERMIT_2, 0) to revoke → super._approve writes _allowances[user][PERMIT_2] = 0 → wallet UI / dApp reads allowance(user, PERMIT_2) → override returns type(uint256).max regardless → user appears to retain unlimited allowance and cannot revoke from this token
proof: L306-309: `allowance` short-circuits to `type(uint256).max` when `spender == PERMIT_2`. This bypass also affects OZ `_spendAllowance` (ERC20.sol L305-315), which reads `allowance(owner, spender)` and skips decrement when value == max. So even after `approve(PERMIT_2, 0)`, `transferFrom` from PERMIT_2 keeps working without consuming allowance, and `allowance(user, PERMIT_2)` keeps reporting max. Wallet revoke tooling (revoke.cash, etc.) cannot revoke this approval.
description: Permit2 allowance is hard-coded to `uint256.max` and cannot be revoked through the standard `approve(PERMIT_2, 0)` flow, breaking user expectations and revoke tooling.
fix: Either document this prominently in token UX and disable approve(PERMIT_2, x) entirely, or remove the override.
```

```
LEAD | contract: DERC20 | function: constructor | bug_class: unvalidated-vesting-duration | group_key: DERC20 | constructor | unvalidated-vesting-duration
code_smells: `vestingDuration_` (L133) stored immutable without bound checks. Zero allowed (handled cleanly — falls into else branch at L291 returning full totalAmount). Absurdly large values (e.g. type(uint256).max) also allowed and would lock vested tokens for impractically long.
description: Deployment with `vestingDuration == 0` plus vested recipients makes pre-mint instantly claimable, silently breaking the "vested allocation" expectation; deployment with extreme duration locks tokens forever.
```

```
LEAD | contract: DERC20 | function: updateMintRate | bug_class: rounding-bricks-rate-update | group_key: DERC20 | updateMintRate | rounding-bricks-rate-update
code_smells: `updateMintRate` calls `mintInflation()` whenever `currentYearStart != 0 && (block.timestamp - lastMintTimestamp) != 0`. `mintInflation` reverts `NoMintableAmount` when computed `mintableAmount` rounds to 0.
description: For supplies under ~1.5e9 wei combined with yearlyMintRate=2e16 and a 1-second delta, `(supply * rate * delta) / (1e18 * 365 days)` rounds to zero, bricking `updateMintRate` until enough time passes for the product to round ≥ 1 wei. Realistic token supplies (>>1.5e9 wei) never trigger this, so informational; relevant only for low-supply edge cases.
```

```
LEAD | contract: DERC20 | function: mintInflation | bug_class: anyone-callable-state-mutation | group_key: DERC20 | mintInflation | anyone-callable-state-mutation
code_smells: `mintInflation` (L197) is `public` with no caller check; anyone can trigger as long as `mintableAmount > 0`. Each call mints to `owner()` and pushes a Trace208 checkpoint for `owner()` and `_totalCheckpoints`.
description: An attacker can call `mintInflation` every block to fragment the inflation schedule into many tiny checkpoints. Self-griefing (caller pays gas), but checkpoint count grows unbounded; downstream `getPastVotes(owner, ts)` pays log2(N) per lookup.
```

```
LEAD | contract: DERC20 | function: lockPool | bug_class: misleading-name-mutable-pool | group_key: DERC20 | lockPool | misleading-name-mutable-pool
code_smells: `lockPool(address pool_)` accepts a new `pool_` on every call and overwrites the prior value. No check that `pool` was unset. Owner can rotate `pool` after `unlockPool` was already called, effectively re-locking against a different address.
description: Owner can swap the lock target post-deployment — admin trust scope but the function name suggests irreversibility.
```

```
LEAD | contract: DERC20 | function: _update | bug_class: pool-zero-default-shadows-transfers | group_key: DERC20 | _update | pool-zero-default-shadows-transfers
code_smells: The pool check `if (to == pool && isPoolUnlocked == false)` does not exclude `pool == address(0)`. Same root cause as the burn FINDING; flagged separately because the same gate affects any future code path that decrements supply.
description: Pre-`lockPool` state has `pool == address(0)`, and the override does not treat zero as a sentinel; any path with `to == address(0)` reverts PoolLocked instead of normal ERC20 behavior.
```

```
LEAD | contract: DERC20 | function: release | bug_class: zero-amount-transfer-noise | group_key: DERC20 | release | zero-amount-transfer-noise
code_smells: `release()` (L273) calls `_transfer(address(this), msg.sender, availableAmount)` even when `availableAmount == 0`. The `hasVestingStarted` modifier only checks `vestingStart > 0` (always true post-deploy), so anyone can call.
description: Any address — even those with no vesting allocation — can call `release()` and emit `Transfer(this, caller, 0)`. Indexers tracking Transfer events for vesting payouts see noise events from arbitrary callers, polluting off-chain accounting.
```
