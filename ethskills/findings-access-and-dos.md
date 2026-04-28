# DERC20 — Access Control & DoS Findings

Target: `0x26E6e2E7a9289B6485c53Cd498dE510d3a8c8ba3` — `src/DERC20.sol`

## [AC-1] One-step ownership transfer can permanently lock owner out
**Severity:** High
**Location:** `Ownable` (not `Ownable2Step`)
**Description:** Typo or compromised UI handing `transferOwnership` a wrong/dead address irrevocably gives ownership away. New owner controls every onlyOwner function and becomes the recipient of all future `mintInflation` calls.
**Recommendation:** `Ownable2Step`.

## [AC-2] `renounceOwnership` permanently bricks pool gating and inflation
**Severity:** High
**Description:** Once renounced (`owner = address(0)`):
- `lockPool`/`unlockPool` unreachable. If last state was locked, all transfers to `pool` revert forever.
- `mintInflation` mints to address(0) → `ERC20InvalidReceiver` → permanent revert.
- `updateMintRate`, `updateTokenURI`, `burn` all dead.
**Recommendation:** Override `renounceOwnership` to revert.

## [AC-3] `lockPool` is a centralization / griefing weapon
**Severity:** High
**Description:** `lockPool(address pool_)` lets owner overwrite `pool` to ANY address. Halt the live AMM, deny any single address from receiving DERC20, etc. `unlockPool` only flips the bool; doesn't clear `pool`.
**Recommendation:** One-shot `lockPool` (`require(pool == address(0))`).

## [AC-4] No timelock on parameter changes
**Severity:** Medium
**Description:** `updateMintRate`, `updateTokenURI`, `lockPool` — instantaneous, no events. Owner can ratchet rate to MAX (=2%/year — bound check `<=`) and immediately mint.
**Recommendation:** 24–72h timelock; dedicated events.

## [AC-5] Constructor allows `recipients_[i] == address(0)`
**Severity:** Low
**Description:** Vested allocation accumulates for `address(0)` and is permanently stuck.
**Recommendation:** `require(recipients_[i] != address(0))`.

## [AC-6] `mintInflation` is permissionless
**Severity:** Info / intentional?
**Description:** Tokens go to `owner()` so no fund redirection — keeper-style pattern. Confirm intent.

## [AC-7] `release()` for empty allocation succeeds as zero-transfer
**Severity:** Info
**Description:** Same as GEN-5.

## [DOS-1] Constructor `recipients_` loop unbounded
**Severity:** Low
**Description:** Self-DoS only.

## [DOS-2] `mintInflation` while-loop is bounded by elapsed years
**Severity:** Low
**Description:** ~5–10k gas per iteration. >1000 years to brick.

## [DOS-3] `_update` reverts on transfer to locked pool
**Severity:** Info
**Description:** Intended gating; layered risks covered above.

## [DOS-4] `burn` and any zero-address transfer revert before first `unlockPool`
**Severity:** Medium
**Location:** `_update` line 301
**Description:** Default `pool == address(0) && !isPoolUnlocked` makes `_update(_, address(0), _)` revert `PoolLocked()`. Owner cannot `burn` until `unlockPool`. Any user transfer to `address(0)` (burn-by-send) reverts. `lockPool(address(0))` re-creates the trap.
**Recommendation:** `if (to != address(0) && to == pool && !isPoolUnlocked) revert PoolLocked();`

## [DOS-5] Renounce-after-lockPool permanently DoSes the pool
**Severity:** High
**Description:** `lockPool(activePool)` → `renounceOwnership()` → all transfers to pool revert forever, no one can unlock.
**Recommendation:** Disable `renounceOwnership`; document operator runbook.

## [DOS-6] `release()` is safe — Info
## [DOS-7] `vestingDuration == 0` div-by-zero is unreachable — Info
## [DOS-8] No external-call attack surface — Info
