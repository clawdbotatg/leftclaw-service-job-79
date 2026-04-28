# DERC20 — ERC20 Specialist Audit Findings

Target: `0x26E6e2E7a9289B6485c53Cd498dE510d3a8c8ba3` — `src/DERC20.sol`

## [ERC20-1] `lockPool` re-lock can permanently freeze a live Uniswap pool
**Severity**: High
**Location**: `lockPool(address)` — `src/DERC20.sol:169-174`
**Description**: `lockPool` is `onlyOwner`, no state guard. Owner can DoS the live AMM by calling `lockPool(currentPool)` again post-unlock — every swap whose token-in routes to the pool reverts. LPs can't add token-side liquidity. Unilateral kill-switch contradicting "bootstrap once" semantics.
**Recommendation**: One-shot setter (`require(pool == address(0))`); emit events.

## [ERC20-2] `lockPool` accepts arbitrary address — owner can blacklist any holder
**Severity**: High
**Description**: No validation. Owner calls `lockPool(victim)` to make every `transfer(victim, x)` revert. Hidden blacklist primitive disguised as pool-lock.
**Recommendation**: Validate `pool_`; restrict admin via timelock+multisig; emit events.

## [ERC20-3] `unlockPool` resets inflation clock, silently destroying accrued mint
**Severity**: Medium
**Location**: `unlockPool()` — `src/DERC20.sol:177-180`
**Description**: Each `unlockPool()` overwrites `currentYearStart`/`lastMintTimestamp` to `block.timestamp`. Combined with re-lockability (ERC20-1), owner can destroy accrued inflation or shift year boundaries.
**Recommendation**: Initialize timestamps in constructor; or guard with `if (currentYearStart == 0)`; or require `mintInflation()` first.

## [ERC20-4] No `vestingDuration > 0` check enables instant vesting bypass
**Severity**: Low
**Description**: With `vestingDuration_ = 0`, `block.timestamp < vestingStart + 0` is false → else branch → `vestedAmount = totalAmount`. Recipient claims 100% in any block after deploy.
**Recommendation**: `require(recipients_.length == 0 || vestingDuration_ > 0)`.

## [ERC20-5] `lockPool` can target `address(this)`, breaking incoming transfers
**Severity**: Low
**Description**: Owner can call `lockPool(address(thisToken))`; any `transfer(token, x)` reverts.
**Recommendation**: Validate `pool_ != address(this)` and `pool_ != address(0)`.

## [ERC20-6] Compound vs. simple inflation undocumented
**Severity**: Low
**Description**: `mintInflation` loop updates `supply += yearMint` between iterations. Compound, not simple. Docs say "yearly".
**Recommendation**: Document explicitly, or cache supply at year start.

## [ERC20-7] `burn()` is `onlyOwner` and burns from `owner()` — non-owners can't self-burn
**Severity**: Info
**Description**: Spec usually expects "anyone burns own tokens". Implementation is admin-only supply shock primitive.
**Recommendation**: If spec intended, change to `_burn(msg.sender, amount)` and remove `onlyOwner`.

## [ERC20-8] Permit2 allowance override is not revocable
**Severity**: Medium
**Description**: `approve(PERMIT_2, 0)` succeeds and updates storage, but override still reports max. OZ v5 `_spendAllowance` reads via the public `allowance` getter — Permit2 always passes the spend check.
**Recommendation**: Conditional override that lets explicit non-zero settings (incl. 0) take precedence.

## [ERC20-9] `approve` not overridden — `Approval` event/`allowance` getter inconsistency
**Severity**: Low
**Description**: `approve(PERMIT_2, 100)` writes 100, emits `Approval(_,_,100)`, but `allowance(_, PERMIT_2)` returns max. Indexers see stale value.
**Recommendation**: Override `approve` to no-op or emit max for PERMIT_2.

## [ERC20-10] `_update` lock is one-way (`to ==`); transfers OUT of locked pool allowed
**Severity**: Info
**Description**: Guard checks only `to == pool`. Likely intentional for v4 hook bootstrap; document.

## [ERC20-11] `release()` zero-amount succeeds; declared error dead code
**Severity**: Info
**Description**: Already covered by GEN-5/PREC-7.

## [ERC20-12] Standard weird-ERC20 footguns confirmed absent
**Severity**: Info
**Description**: No fee-on-transfer, no rebasing, no zero-amount revert, no transfer-to-self revert, no ERC777/677 hooks, no transfer pause, decimals=18, return values present and standard, EIP-2612 standard via OZ.
