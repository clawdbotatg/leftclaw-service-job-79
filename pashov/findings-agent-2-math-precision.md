# Pashov Agent-2 — Math/Precision Findings (full)

Target: `src/DERC20.sol` at 0x26E6e2E7a9289B6485c53Cd498dE510d3a8c8ba3 (Base)

## Summary

The DERC20 inflation math has two real precision/overflow bugs: `mintInflation` reverts on tiny accruals (truncation-to-zero) which then DoSes `updateMintRate`, and the triple product `supply * yearlyMintRate * dt` overflows uint256 well below the OZ ERC20Votes 2^208 supply cap, bricking inflation for high-supply deployments. Vesting math has a parallel intermediate-overflow exposure for pathological constructor parameters and a zero-amount-grief in `release()`. Rounding directions are correct (favor non-inflated holders); compounding via frequent `mintInflation` calls extracts a tiny bonus (~0.02%/yr) but is a standard DeFi tradeoff.

---

```
FINDING | contract: DERC20 | function: updateMintRate | bug_class: precision-truncation-dos | group_key: DERC20 | updateMintRate | precision-truncation-dos
path: owner -> updateMintRate(newRate) -> mintInflation() called when (block.timestamp - lastMintTimestamp) > 0 -> (supply * yearlyMintRate * dt) / (1e18 * 365 days) truncates to 0 -> require(mintableAmount > 0, NoMintableAmount()) reverts -> updateMintRate reverts
proof: With supply = 1e11 wei, rate = 1e14 (0.01%), dt = 1 sec: numerator = 1e11 * 1e14 * 1 = 1e25; denom = 1e18 * 31_536_000 = 3.1536e25; partialYearMint = 1e25 / 3.1536e25 = 0 (truncated). require(0 > 0) reverts. Even at supply = 1e9 wei, rate = 1e15, dt = 1: 1e9 * 1e15 * 1 = 1e24 < 3.1536e25 -> 0 -> revert. For low-supply tokens or right after `unlockPool()` (dt small), the owner cannot lower the mint rate.
description: When totalSupply is small relative to yearlyMintRate * elapsed, mintInflation truncates to 0 and reverts on `NoMintableAmount`, blocking the legitimate `updateMintRate` admin call until enough time elapses for accrual to round above zero.
fix: In `updateMintRate` inline the accrual logic and skip _mint when mintableAmount==0, or wrap the inner call in try/catch and ignore `NoMintableAmount`.
```

```
FINDING | contract: DERC20 | function: mintInflation | bug_class: intermediate-overflow | group_key: DERC20 | mintInflation | intermediate-overflow
path: high-supply deployment (still under OZ ERC20Votes cap) -> mintInflation accrual -> `supply * yearlyMintRate_ * timeLeftInCurrentYear` overflows uint256 -> revert -> inflation permanently bricked
proof: ERC20Votes caps totalSupply at 2^208 - 1 ≈ 4.11e62. yearlyMintRate ≤ 0.02e18 = 2e16. timeLeftInCurrentYear = 365 days = 3.1536e7. Product upper bound = 4.11e62 * 2e16 * 3.1536e7 ≈ 2.59e86. uint256 max ≈ 1.158e77. Overflow threshold for the supply factor: 1.158e77 / (2e16 * 3.1536e7) ≈ 1.83e53 wei. Any deployment with `initialSupply > 1.83e53` (allowed by OZ cap up to 4.11e62) overflows on the very first full-year iteration of the while loop, permanently bricking mintInflation. cyb3rwr3n's own deployed supply is far below this, but other Doppler tokens cloned from this contract are exposed.
description: The triple-product `supply * yearlyMintRate_ * timeLeftInCurrentYear` overflows uint256 for legal supplies above ~1.83e53 wei (well below the ERC20Votes 2^208 cap), permanently bricking `mintInflation` for such deployments.
fix: Use OpenZeppelin `Math.mulDiv` (512-bit intermediate): `Math.mulDiv(supply, yearlyMintRate_ * timeLeftInCurrentYear, 1 ether * 365 days)`. Alternatively cap initialSupply in the constructor.
```

```
FINDING | contract: DERC20 | function: computeAvailableVestedAmount | bug_class: intermediate-overflow | group_key: DERC20 | computeAvailableVestedAmount | intermediate-overflow
path: malicious / careless deployer sets large totalAmount and large vestingDuration -> in vesting window, `totalAmount * (block.timestamp - vestingStart)` overflows uint256 -> release() reverts until full vesting kicks in (else branch)
proof: totalAmount ≤ 0.1 * initialSupply ≤ 0.1 * 2^208 ≈ 4.11e61. (block.timestamp - vestingStart) bounded by vestingDuration. Overflow when `totalAmount * elapsed > 2^256 ≈ 1.158e77`. With totalAmount = 4.11e61, overflow at elapsed > 2.82e15 sec. With totalAmount = 1e60 (still below cap), overflow at elapsed > 1.16e17. Realistic deployments (1e26 totalAmount, 100 yr duration) are safe. Pathological-but-legal parameter combos overflow.
description: For pathological constructor parameters (huge totalAmount × huge vestingDuration), the multiplication in `computeAvailableVestedAmount` overflows, bricking `release()` during the vesting window.
fix: Use `Math.mulDiv(totalAmount, elapsed, vestingDuration)` in the if-branch.
```

```
FINDING | contract: DERC20 | function: release | bug_class: zero-amount-griefing | group_key: DERC20 | release | zero-amount-griefing
path: any caller (no vesting entry) -> release() -> computeAvailableVestedAmount returns 0 -> _transfer(this, msg.sender, 0) succeeds -> emits zero-value Transfer event, wastes gas
proof: For msg.sender with no vesting entry: getVestingDataOf[msg.sender].totalAmount = 0. computeAvailableVestedAmount: vestedAmount = 0 * elapsed / vestingDuration = 0. Returns 0 - 0 = 0. release() then `_transfer(this, msg.sender, 0)` — succeeds, emits Transfer(this, msg.sender, 0). Self-griefing only.
description: release() is callable by anyone with no vesting allocation, performing a zero-value transfer that wastes gas and emits noise events.
fix: `require(availableAmount > 0, ReleaseAmountInvalid());` before the transfer.
```

```
FINDING | contract: DERC20 | function: mintInflation | bug_class: compounding-rounding-amplification | group_key: DERC20 | mintInflation | rounding-compounding
path: anyone -> repeatedly call mintInflation at high frequency over a year -> each call updates totalSupply -> next iteration uses inflated supply -> total minted exceeds the headline 2% nominal rate
proof: Strategy A (one call/year): yearMint = supply * 0.02. Strategy B (continuous): supply grows as supply_0 * e^(0.02 * t/year). Over 1 year B mints supply_0 * (e^0.02 - 1) ≈ supply_0 * 0.02020134, vs A's 0.02 — a ~0.0067% bonus per year. Each per-call truncation loses < 1 wei (negligible at supply ≥ 1e21). Net: continuous calling extracts up to ~e^0.02 - 1 - 0.02 ≈ 0.0201% extra inflation/year. Within the spirit of the cap, but the contract's "Inflation can't be more than 2% of token supply per year" comment in updateMintRate is technically violated.
description: Frequent mintInflation calls extract ~0.02%/yr of extra inflation via continuous compounding, exceeding the documented 2% nominal cap.
fix: Document the compounding behavior, or apply `1 - exp(-rate * dt)` formula. Most projects accept this drift.
```

```
LEAD | contract: DERC20 | function: mintInflation | bug_class: unbounded-loop-gas | group_key: DERC20 | mintInflation | unbounded-loop-gas
code_smells: `while (block.timestamp > currentYearStart_ + 365 days)` iterates once per full elapsed year. If mintInflation is unattended for N years, loop runs N times (~5-10k gas each). Block-gas-limit hit only at >>1000 years of neglect.
description: Stale-protocol DoS only at extreme abandonment timescales; not a meaningful attack vector but unbounded by design — a one-line iteration cap or per-call max-years would harden it.
```

```
LEAD | contract: DERC20 | function: computeAvailableVestedAmount | bug_class: division-by-zero | group_key: DERC20 | computeAvailableVestedAmount | division-by-zero
code_smells: If vestingDuration_ = 0 in constructor, the if-branch `block.timestamp < vestingStart + 0` reduces to `block.timestamp < vestingStart` — always false (vestingStart = block.timestamp). Else-branch returns totalAmount. Currently safe by accident of timestamp ordering, but the bound vestingDuration_ is unchecked.
description: vestingDuration=0 is admissible (tokens vest immediately via else-branch); not exploitable today but missing guardrail (`require(vestingDuration_ > 0)`).
```

```
LEAD | contract: DERC20 | function: unlockPool | bug_class: state-reset-loses-accrued-inflation | group_key: DERC20 | unlockPool | inflation-state-reset
code_smells: unlockPool() unconditionally sets `currentYearStart = lastMintTimestamp = block.timestamp` regardless of prior state. Owner self-harm — second call to unlockPool wipes accrued-but-unminted inflation since prior lastMintTimestamp.
description: Owner double-call to unlockPool silently drops accrued mintable amount; admin self-harm only, no user-facing exploit.
```
