# DERC20 — General Solidity/EVM Audit Findings

**Target:** `DERC20` (cyb3rwr3n) at `0x26E6e2E7a9289B6485c53Cd498dE510d3a8c8ba3` on Base mainnet
**Source:** `src/DERC20.sol`
**Compiler:** Solidity 0.8.26, optimizer enabled (runs=0)
**Inheritance:** OZ v5 `ERC20`, `ERC20Permit`, `ERC20Votes`, `Ownable`
**Checklist:** evm-audit-general

## Summary

- Critical: 0 | High: 0 | Medium: 3 | Low: 5 | Info: 4

## [GEN-1] `lockPool` allows owner to re-lock and brick the canonical pool at any time
**Severity:** Medium
**Category:** evm-audit-general
**Location:** `lockPool()` — `src/DERC20.sol:169-174`
**Description:** `lockPool(address pool_)` is permanently `onlyOwner` and unconditionally rewrites both `pool` and sets `isPoolUnlocked = false`. There is no `whenLocked` / "first call only" guard. After `unlockPool()` has been called and the token is trading freely, the owner can at any time call `lockPool(pool)` again. Any transfer whose `to == pool` then reverts with `PoolLocked()`. Owner can effectively freeze sells indefinitely.
**Proof of Concept:**
1. `unlockPool()`; pool trades normally.
2. Owner observes a large sell, front-runs with `lockPool(pool)`.
3. Every router that delivers tokens to the pool reverts.
**Recommendation:** Make pool lifecycle one-way:
```solidity
function lockPool(address pool_) external onlyOwner {
    require(pool == address(0), "pool already set");
    pool = pool_;
}
```

## [GEN-2] `burn(amount)` is owner-only but burns from `owner()` — confusing & doc-mismatch
**Severity:** Low
**Location:** `burn()` — `src/DERC20.sol:223-227`
**Description:** `burn(amount) external onlyOwner { _burn(owner(), amount); }` always burns from whatever address `owner()` returns. NatSpec is ambiguous.
**Recommendation:** Rename `burnFromOwner` or accept explicit `from`; clarify NatSpec.

## [GEN-3] ERC20Votes uses default `block.number` clock on Base
**Severity:** Medium
**Location:** Inheritance of `ERC20Votes` without `clock()` override
**Description:** OZ v5 `Votes.clock()` defaults to `Time.blockNumber()`. Deployed on Base (~2s blocks), `getPastVotes` indexes by block number. A DAO computing `block.number - 7200` expecting "1 day" actually gets ~4 hours. EIP-6372 explicitly recommends overriding on L2s.
**Recommendation:**
```solidity
function clock() public view override returns (uint48) { return uint48(block.timestamp); }
function CLOCK_MODE() public pure override returns (string memory) { return "mode=timestamp"; }
```

## [GEN-4] `mintInflation` is permissionless — precision-loss griefing
**Severity:** Medium
**Location:** `mintInflation()` — `src/DERC20.sol:185-217`
**Description:** `mintInflation` is `public`. Anyone can call. Each call sets `lastMintTimestamp = block.timestamp`. With 2s blocks and per-call truncation, repeated calls undermint owner inflation versus a single call.
**Recommendation:** `function mintInflation() public onlyOwner { ... }`.

## [GEN-5] `release()` does not validate `availableAmount > 0`; declared error is dead code
**Severity:** Info
**Location:** `release()` — `src/DERC20.sol:261-265`
**Description:** Random EOA calls `release()` → succeeds, no revert, emits zero-value Transfer. `ReleaseAmountInvalid()` declared but unused.
**Recommendation:** `require(availableAmount > 0, ReleaseAmountInvalid());`

## [GEN-6] `hasVestingStarted` modifier is vacuous
**Severity:** Info
**Location:** `src/DERC20.sol:97-100, 261`
**Description:** Constructor unconditionally sets `vestingStart = block.timestamp` (always > 0). The modifier never reverts; `VestingNotStartedYet` is dead code.
**Recommendation:** Remove the modifier and unused error.

## [GEN-7] `allowance` override creates view/storage inconsistency for Permit2
**Severity:** Low
**Location:** `allowance()` — `src/DERC20.sol:294-297`
**Description:** Returns `type(uint256).max` for spender = Permit2. But `transferFrom` reads underlying storage. `approve(PERMIT_2, 0)` writes 0 to storage but `allowance()` still returns max — IERC20 spec violation. UI sees max, skips permit, then `transferFrom` reverts.
**Recommendation:** Override `transferFrom` to skip `_spendAllowance` when `msg.sender == PERMIT_2`, or remove the `allowance` override.

## [GEN-8] `currentYearStart` only initialised by `unlockPool` — couples lifecycles, repeated unlocks erase accrued inflation
**Severity:** Low
**Location:** `mintInflation()` line 186, `unlockPool()` line 179
**Description:** `mintInflation` requires `currentYearStart != 0`. Only `unlockPool()` sets it. Owner can call `unlockPool` to *erase* pending inflation by resetting timestamps.
**Recommendation:** Initialise both timestamps in constructor; gate `unlockPool` with `require(!isPoolUnlocked)`.

## [GEN-9] `_update` pool-lock check uses `to == pool` — `_burn` reverts before `lockPool` is ever called
**Severity:** Low
**Location:** `_update()` — `src/DERC20.sol:300-304`
**Description:** Before first `lockPool`, `pool == address(0)`. `_burn(addr, x)` calls `_update(addr, address(0), x)` → check evaluates true → reverts `PoolLocked()`.
**Recommendation:** `if (to != address(0) && to == pool && !isPoolUnlocked) revert PoolLocked();`

## [GEN-10] Constructor: unbounded loop over `recipients_`; per-iteration cap creates duplicate footgun
**Severity:** Low
**Location:** Constructor — `src/DERC20.sol:142-150`
**Description:** Unbounded `recipients_`; duplicates pass early caps then revert later. Silent deployment footgun.
**Recommendation:** Document/enforce uniqueness; add length cap.

## [GEN-11] Pragma `^0.8.24` + PUSH0 default
**Severity:** Info
**Location:** pragma — `src/DERC20.sol:2`
**Description:** Compiled with 0.8.26 emits PUSH0 (Shanghai). Fine on Base; fragile on non-Shanghai chains.

## [GEN-12] No events emitted on `lockPool`/`unlockPool`/`updateMintRate`/`updateTokenURI`/`burn`
**Severity:** Info
**Description:** Owner-privileged state changes have no events.
