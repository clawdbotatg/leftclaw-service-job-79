# Pashov Agent-1 — Vector-Scan Findings

## Vector Triage (266 classified)

- **Investigate (7):** V4, V12, V50, V95, V119, V134, V163

## FINDINGs

### [P1-F1] `unlockPool` resets accumulator without settlement
**Group:** `DERC20 | unlockPool | rate-change-without-settling-accumulator`
**Path:** owner unlocks at T0 → time passes without `mintInflation` → owner unlocks again at T1 → lines 190–191 unconditionally execute `currentYearStart = lastMintTimestamp = block.timestamp` → all inflation owed for [T0, T1] permanently erased.
**Proof:** With `initialSupply=1e27`, `yearlyMintRate=2e16`, 180 days idle: `1e27 × 0.02 × (15552000/31536000) ≈ 9.86e24` wei pending — silently discarded.
**Fix:** `require(currentYearStart == 0, AlreadyUnlocked());` OR call `mintInflation()` first when nonzero.

### [P1-F2] `lockPool` unbounded post-launch reassignment
**Group:** `DERC20 | lockPool | unbounded-pool-reassignment`
**Path:** owner can repeatedly call `lockPool(victimAddress)` post-launch → `pool = victimAddress, isPoolUnlocked = false` → every transfer to victim reverts → per-address blacklist primitive.
**Fix:** `require(pool == address(0), PoolAlreadySet());` plus one-way `unlockPool`.

### [P1-F3] Vesting `release()` censorship via shared guard
**Group:** `DERC20 | release | vesting-recipient-equals-pool`
**Path:** vested recipient address = current `pool` → `release()` → `_transfer(this, recipient, amount)` → `_update` sees `to == pool && isPoolUnlocked == false` → reverts.
**Fix:** route `release()` via `super._update` directly, or exempt `from == address(this)`.

### [P1-F4] Renounce bricks inflation via mint to address(0)
**Group:** `DERC20 | mintInflation | renounce-bricks-inflation`
**Path:** `renounceOwnership()` → `owner() == address(0)` → `mintInflation` reaches `_mint(owner(), x)` → `ERC20InvalidReceiver(address(0))` → permanent DoS.
**Fix:** `require(owner() != address(0), OwnerRenounced());` or override `renounceOwnership`.

### [P1-F5] `_update` blocks burn before first `lockPool`
**Group:** `DERC20 | _update | burn-blocked-pre-lockPool`
**Path:** default `pool == address(0)`, `isPoolUnlocked == false`. `burn` → `_update(_, address(0), _)` → reverts `PoolLocked`.
**Fix:** `if (to != address(0) && to == pool && !isPoolUnlocked) revert PoolLocked();`

### [P1-F6] Constructor accepts `vestingDuration_ == 0`
**Group:** `DERC20 | constructor | vesting-with-zero-duration`
**Path:** `vestingDuration_ = 0` + recipients → instant 100% vest, no cliff. Else-branch returns full `totalAmount`.
**Fix:** `require(recipients_.length == 0 || vestingDuration_ > 0);`

### [P1-F7] Constructor accepts `recipients_[i] == address(0)`
**Group:** `DERC20 | constructor | vesting-recipient-zero`
**Path:** vested portion minted to `address(this)`, but `address(0)` cannot call `release()` → permanent stuck tokens still counted in totalSupply.
**Fix:** `require(recipients_[i] != address(0));`

### [P1-F8] `release()` zero-amount event spam
**Group:** `DERC20 | release | unguarded-zero-release`
**Fix:** `require(availableAmount > 0, NothingToRelease());`

### [P1-F9] `hasVestingStarted` modifier always passes
**Group:** `DERC20 | release | always-true-modifier`
**Description:** `vestingStart = block.timestamp` in constructor → modifier check tautological → `VestingNotStartedYet` unreachable.

## LEADs

### [P1-L1] `mintInflation` overflow at near-uint208 supply
**Description:** `supply * rate * dt` overflow threshold `~1.83e53` wei (well below uint208 cap 4.1e62). Future Doppler clones with huge supply would brick.
**Fix:** `Math.mulDiv`.

### [P1-L2] Permit2 unrevocable allowance — known design but worth flagging.

### [P1-L3] Missing events on `lockPool`/`unlockPool`/`updateMintRate`/`updateTokenURI`/`mintInflation`/`release`/`burn`.

### [P1-L4] Constructor: tiny `initialSupply` (<10 wei) makes `maxPreMintPerAddress` round to 0.

### [P1-L5] Adjacent address parameters `recipient` / `owner_` with no distinctness check — silent argument swap risk.

### [P1-L6] `updateMintRate` propagates reverts from internal `mintInflation` (rounding-zero, post-renounce zero-receiver).
