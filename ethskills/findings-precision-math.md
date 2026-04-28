# DERC20 Precision & Math Audit — Findings

Target: `0x26E6e2E7a9289B6485c53Cd498dE510d3a8c8ba3` (Base) | Source: `src/DERC20.sol`

## [PREC-1] `updateMintRate` DoS when accrued inflation rounds to zero
**Severity**: Medium
**Location**: `updateMintRate()` — `src/DERC20.sol:241-243` (revert at line 212 of `mintInflation()`)
**Description**: `updateMintRate` calls `mintInflation()` whenever `currentYearStart != 0 && (block.timestamp - lastMintTimestamp) != 0`. `mintInflation()` reverts `NoMintableAmount()` if accrual `(supply * yearlyMintRate * dt) / (1 ether * 365 days)` truncates to 0. For low supply, low rate, or small `dt` this is a deterministic precision-loss DoS that blocks legitimate rate updates.
**Recommendation**:
```solidity
if (currentYearStart != 0 && block.timestamp > lastMintTimestamp) {
    uint256 pending = (totalSupply() * yearlyMintRate * (block.timestamp - lastMintTimestamp))
                       / (1 ether * 365 days);
    if (pending > 0) mintInflation();
    else lastMintTimestamp = block.timestamp;
}
yearlyMintRate = newMintRate;
```

## [PREC-2] Permissionless `mintInflation()` enables precision-loss griefing
**Severity**: Medium
**Location**: `mintInflation()` — `src/DERC20.sol:185-217`
**Description**: `mintInflation()` is `public`. Each call rounds down accrual; `floor(Σ x_i) ≥ Σ floor(x_i)`. Bot calling every Base block (~2s) reduces total yearly mint vs natural batching.
**Recommendation**: `function mintInflation() public onlyOwner { ... }`.

## [PREC-3] Constructor never validates `vestingDuration_ > 0`
**Severity**: Low
**Location**: constructor; divisor used at line 278
**Description**: `vestingDuration_ = 0` plus recipients → tokens immediately withdrawable, silently violating "vesting" intent.
**Recommendation**: `if (length > 0) require(vestingDuration_ > 0);`

## [PREC-4] `mintInflation` loop relies on undocumented invariant `lastMintTimestamp ≤ currentYearStart + 365 days`
**Severity**: Low
**Location**: `src/DERC20.sol:197`
**Description**: `currentYearStart_ + 365 days - lastMintTimestamp_` underflows in 0.8 if invariant breaks. Maintained today but fragile.
**Recommendation**: Saturating subtraction, or invariant comments.

## [PREC-5] `mintInflation` triple-product overflow at near-uint208 supply
**Severity**: Low (this token: harmless; future Doppler clones with huge supply: real)
**Description**: `supply * yearlyMintRate * timeLeftInCurrentYear` overflows uint256 for `supply > ~1.83e53` wei (well below the OZ ERC20Votes 2^208 cap of ~4.1e62).
**Recommendation**: Use `Math.mulDiv(supply, rate * dt, 1 ether * 365 days)`.

## [PREC-6] Inflation accrual uses fixed 365-day year (no leap-year handling)
**Severity**: Info
**Description**: 365 days vs 365.2425. Effective max APY drifts ~0.07%. Conventional in DeFi.

## [PREC-7] `release()` allows zero-amount transfer
**Severity**: Info
**Description**: Wastes gas, emits noise, ignores already-declared `ReleaseAmountInvalid` error.

## [PREC-8] `computeAvailableVestedAmount` intermediate-overflow for pathological params
**Severity**: Info
**Description**: `totalAmount * (block.timestamp - vestingStart)` overflows for `totalAmount * elapsed > 2^256`. Realistic deployments safe.
**Recommendation**: `Math.mulDiv` if total/duration are user-controlled.

## [PREC-9] Compounding via frequent calls extracts ~0.02%/yr extra inflation
**Severity**: Info
**Description**: Continuous compounding (Σ many calls) > simple yearly rate by `(e^0.02 - 1) - 0.02 ≈ 0.0201%`. Within spirit of cap; documentation gap.
