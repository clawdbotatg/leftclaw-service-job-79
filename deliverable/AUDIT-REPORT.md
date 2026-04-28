# Smart Contract Audit Report — DERC20 (cyb3rwr3n)

**Auditor:** clawdbotatg (Job #79, leftclaw.services)
**Date:** 2026-04-28
**Methodology:** Two parallel multi-agent audit pipelines:
1. **ethskills.com/audit** — 6 specialist Opus subagents (general, precision-math, erc20, governance, signatures, access-control + dos)
2. **pashov solidity-auditor** — 8 specialist Opus subagents (vector-scan, math-precision, access-control, economic-security, execution-trace, invariant, periphery, first-principles)

Total: **14 parallel Opus subagents** running domain-specific checklists against the verified source.

---

## Target

| Field | Value |
|---|---|
| Name | cyb3rwr3n / cyb3rwr3n |
| Address | `0x26E6e2E7a9289B6485c53Cd498dE510d3a8c8ba3` |
| Chain | Base mainnet (8453) |
| Compiler | 0.8.26+commit.8a97fa7a, optimizer enabled (runs=0) |
| Inheritance | OZ v5.0.0 `ERC20`, `ERC20Permit`, `ERC20Votes`, `Ownable` |
| Decimals | 18 |
| Total supply | 100,000,000,000 (1e29) |
| Owner | `0x660eAaEdEBc968f8f3694354FA8EC0b4c5Ba8D12` |
| Source | Verified via Sourcify (partial match) |
| Identity | Doppler protocol DERC20 — memecoin launchpad token integrating with Uniswap v4 pools, vesting schedules, owner-controlled inflation |

---

## Executive Summary

DERC20 is a small (~330 lines) OZ v5 ERC20 token with three non-standard behaviors layered on top: (1) per-recipient vesting unlocked by `release()`, (2) owner-controlled annual inflation capped at 2%/yr, (3) a "pool lock" gate that blocks transfers into a configurable address while locked. The overall architecture is conventional and the Solidity-level cryptography (EIP-712 permit, ERC20Votes delegation, ECDSA recovery) is unmodified OZ v5.0.0 — those surfaces are clean.

**The risk is concentrated in the privileged-control surface.** The "pool lock" mechanism is implemented as a powerful and under-restricted primitive: the owner can re-target it at any address, re-engage it after unlock, and combine it with `Ownable.renounceOwnership` to permanently brick the live AMM pool with no recovery path. The default `pool == address(0)` value collides with the burn destination, breaking `burn()` until the owner first calls a setup function. The owner also mints up to 2%/year directly to themselves with no timelock or DAO oversight, making them a permanent super-voter for any downstream Governor consuming this token.

There are **no Critical findings** (no third-party direct fund loss without preconditions). Several **High** findings concentrate around the centralization/freeze primitive cluster and a renounce-after-lock permanent DoS. Multiple **Medium** findings cover precision/accounting issues, irrevocable Permit2 allowance, dilution dynamics, and missing governance UX hooks.

### Severity Counts (deduplicated)

| Severity | Count | Themes |
|---|---|---|
| Critical | 0 | — |
| High | 4 | Centralization/freeze cluster (lockPool re-lock, lockPool arbitrary blacklist, Ownable 1-step transfer, renounce-after-lockPool permanent DoS) |
| Medium | 8 | Permissionless `mintInflation` precision-grief, `updateMintRate` truncation DoS, default `_update` collides with burn, `unlockPool` clobbers inflation accrual, irrevocable Permit2 allowance, owner super-voter via 2%/yr inflation, undelegated voting power on vested + retail balances, default `block.number` clock on Base |
| Low | 12 | Constructor input validation gaps, missing events, dead modifier/error, `lockPool(address(this))` self-DoS, compound vs simple inflation, soft-veto vector, mintInflation overflow at extreme supply, etc. |
| Info | 10 | Documentation, leap-year, ERC-1271 SCW UX, etc. |

---

## High-Severity Findings

### [H-1] `lockPool` is repeatable post-unlock — owner can permanently freeze pool / blacklist any address

**Severity:** High
**Confluence:** ethskills `[ERC20-1] [ERC20-2] [AC-3]` + pashov `[P1-F2] [P4-F1] [P5-F5] [P6-F1] [P8-F2]` — flagged independently by **8 of 14 agents**.
**Location:** `src/DERC20.sol:169-174`

```solidity
function lockPool(address pool_) external onlyOwner {
    pool = pool_;
    isPoolUnlocked = false;
}
```

**Description:** `lockPool` has no state guard — it is callable repeatedly with **any address**, including after `unlockPool()` has graduated the token. The function:
1. Re-locks the live Uniswap v4 pool: every swap whose token-in routes to the pool reverts with `PoolLocked()` until the owner unlocks again. Sells/adds bricked.
2. Acts as a per-address blacklist primitive: `lockPool(victim)` makes every `transfer(_, victim, _)` revert. The "pool" semantic is misleading — the gate is just `to == storedAddress`.
3. Blocks vesting `release()` for any recipient whose address is set as `pool`, since `release()` routes its `_transfer(address(this), msg.sender, amount)` through the same `_update` guard.

**Proof of concept:**
1. Token launches; `unlockPool()` called; trading enabled.
2. Owner observes a sell in mempool, front-runs with `lockPool(uniswapV4PoolAddress)` → `isPoolUnlocked = false`.
3. The sell reverts. All future sells revert until owner relents.

**Recommendation:**
```solidity
function lockPool(address pool_) external onlyOwner {
    require(pool == address(0), "pool already set");
    require(pool_ != address(0) && pool_ != address(this), "invalid pool");
    pool = pool_;
}
```
Plus make `unlockPool` one-way (no re-engagement).

---

### [H-2] One-step ownership transfer (`Ownable`, not `Ownable2Step`)

**Severity:** High
**Confluence:** ethskills `[AC-1]`.
**Location:** Inheritance line 66.

**Description:** A typo or compromised UI passing a wrong/dead address to `transferOwnership` immediately and irrevocably hands control to that address. The new owner controls every `onlyOwner` function and becomes the sole recipient of all future `mintInflation()` calls (line 216 mints to `owner()`). Combined with [H-1] and [H-3], the blast radius is the entire trading surface.

**Recommendation:** Inherit `Ownable2Step`; require `acceptOwnership` confirmation on transfer.

---

### [H-3] `renounceOwnership` permanently bricks pool gating, inflation, burn

**Severity:** High
**Confluence:** ethskills `[AC-2] [DOS-5]` + pashov `[P1-F4] [P3-L6] [P8-L6]`.
**Location:** Inherited from OZ `Ownable` — not overridden.

**Description:** Once renounced (`owner = address(0)`):
- `lockPool`/`unlockPool`/`updateMintRate`/`updateTokenURI`/`burn` are unreachable.
- If renounce was preceded by `lockPool(activePool)`, **all transfers to the pool revert forever** — no one can call `unlockPool`. Realizes [H-1] in permanent form.
- `mintInflation()` is still callable by anyone but reaches `_mint(address(0), x)` → reverts `ERC20InvalidReceiver` → inflation accrual permanently dead.

**Recommendation:** Override `renounceOwnership` to revert. Document operator runbook: never renounce while pool is locked.

---

### [H-4] Renounce-after-lockPool permanently DoSes the AMM

**Severity:** High (specific concrete realization of H-3)
**Confluence:** ethskills `[DOS-5]` + pashov `[P1-F4]`.
**Sequence:** owner calls `lockPool(activePool)` → `renounceOwnership()` → every transfer to `activePool` reverts forever, no one can unlock. LPs can withdraw tokens *from* the pool but no buys/adds work. Major economic harm if pool is the primary venue.

**Recommendation:** Same as H-3.

---

## Medium-Severity Findings

### [M-1] `mintInflation` is permissionless — precision-loss griefing and snapshot manipulation

**Severity:** Medium
**Confluence:** ethskills `[GEN-4] [PREC-2] [GOV-5] [AC-6]` + pashov `[P3-F2] [P4-L1] [P6-F4] [P7-L3] [P8-L3]` — **9 of 14 agents**.
**Location:** `src/DERC20.sol:185` — `function mintInflation() public { ... }`

**Description:**
- Anyone can call. Each call advances `lastMintTimestamp = block.timestamp`. Because integer division floors, `floor(Σ x_i) ≥ Σ floor(x_i)` — calling every Base block (~2s) cumulatively reduces the owner's total annual mint.
- Permissionless calls allow snapshot manipulation: any caller can raise `_totalSupplyCheckpoints` immediately before a Governor's snapshot, raising the quorum bar.
- Each call writes a new ERC20Votes Trace208 checkpoint. Indexers and `getPastVotes` lookups pay log2(N) per query; unbounded checkpoint accumulation possible.

**Recommendation:** Restrict to `onlyOwner`. `updateMintRate` continues to call it internally.

---

### [M-2] `updateMintRate` reverts when accrued inflation rounds to zero

**Severity:** Medium
**Confluence:** ethskills `[PREC-1]` + pashov `[P2-F1] [P5-F2] [P6-L6] [P8-F4]`.
**Location:** `src/DERC20.sol:241-243` (revert at line 212 of `mintInflation`)

**Description:** `updateMintRate` calls `mintInflation()` whenever `currentYearStart != 0 && (block.timestamp - lastMintTimestamp) != 0`. `mintInflation()` reverts `NoMintableAmount()` if `(supply * rate * dt) / (1 ether * 365 days)` truncates to 0. For low supply, low rate, or small `dt` (especially right after `unlockPool()`), this is a deterministic precision-loss DoS that blocks legitimate rate updates.

Also: when `yearlyMintRate == 0`, the inner `mintInflation()` always reverts → `updateMintRate` becomes permanently stuck at zero rate.

**Recommendation:**
```solidity
if (currentYearStart != 0 && block.timestamp > lastMintTimestamp) {
    uint256 pending = (totalSupply() * yearlyMintRate * (block.timestamp - lastMintTimestamp))
                       / (1 ether * 365 days);
    if (pending > 0) mintInflation();
    else lastMintTimestamp = block.timestamp;
}
yearlyMintRate = newMintRate;
```

---

### [M-3] `_update` pool-lock check collides with burn destination

**Severity:** Medium
**Confluence:** ethskills `[GEN-9] [DOS-4]` + pashov `[P1-F5] [P4-F2] [P5-F1] [P6-F2] [P7-F1] [P8-F1]` — **8 of 14 agents**.
**Location:** `_update()` — `src/DERC20.sol:300-304`

**Description:** Default `pool == address(0)` and `isPoolUnlocked == false`. The check `if (to == pool && !isPoolUnlocked)` evaluates true for `to == address(0)`. Consequences:
1. `burn()` reverts with misleading `PoolLocked()` until the owner first calls `lockPool(non-zero)` or `unlockPool()`.
2. Any user transfer to `address(0)` (a common "burn-by-send" UX) reverts.
3. If owner later calls `lockPool(address(0))`, the trap reactivates.

**Recommendation:**
```solidity
if (to != address(0) && to == pool && !isPoolUnlocked) revert PoolLocked();
```

---

### [M-4] `unlockPool` resets inflation clock — silently destroys accrued mintable

**Severity:** Medium
**Confluence:** ethskills `[GEN-8] [ERC20-3]` + pashov `[P1-F1] [P4-F4] [P5-F3] [P6-F3] [P8-F3]`.
**Location:** `src/DERC20.sol:177-180`

**Description:** Each `unlockPool()` call unconditionally overwrites `currentYearStart = lastMintTimestamp = block.timestamp` without first calling `mintInflation()`. Combined with the re-lockability of `lockPool` ([H-1]), the owner can call `lockPool` then `unlockPool` to reset the per-year inflation accumulator, destroying up to a year of accrued mintable inflation that was never minted. The function violates its own contract's internal pattern — `updateMintRate` correctly settles before changing state.

**Recommendation:**
```solidity
function unlockPool() external onlyOwner {
    if (currentYearStart != 0 && block.timestamp > lastMintTimestamp) mintInflation();
    isPoolUnlocked = true;
    if (currentYearStart == 0) {
        currentYearStart = block.timestamp;
        lastMintTimestamp = block.timestamp;
    }
}
```
Or: make `unlockPool` one-shot.

---

### [M-5] Irrevocable infinite Permit2 allowance

**Severity:** Medium
**Confluence:** ethskills `[GEN-7] [ERC20-8] [ERC20-9] [SIG-1]` + pashov `[P3-F1] [P4-F3] [P5-F4] [P6-F5] [P7-F4] [P8-F5]` — **10 of 14 agents**.
**Location:** `allowance()` override — `src/DERC20.sol:294-297`

**Description:** Every holder grants `type(uint256).max` to `PERMIT_2 = 0x000000000022D473030F116dDEE9F6B43aC78BA3` from genesis with no signature, no `approve()` call, and no `Approval` event. **The allowance is non-revocable at the token layer:** `approve(PERMIT_2, 0)` writes storage but the override returns max regardless, and OZ v5 `_spendAllowance` reads the public override. Off-chain indexers (revoke.cash, Etherscan) see MAX_UINT for every holder with zero `Approval` events backing it — invariant violation.

This is a known Doppler design choice but materially deviates from EIP-20/EIP-2612 user expectations.

**Recommendation:**
- **Minimum:** prominent NatSpec warning; document that the Permit2 trust assumption is permanent.
- **Better:** opt-out flag (`mapping(address => bool) public permit2Disabled`).
- **Alternative:** consult storage first — `if (spender == PERMIT_2 && super.allowance(o,s) > 0) return type(uint256).max;` (lets explicit zero take precedence).

---

### [M-6] Owner mints up to 2%/yr directly — permanent super-voter

**Severity:** Medium
**Confluence:** ethskills `[GOV-1]`.
**Location:** `mintInflation()` lines 185–217; `updateMintRate()` lines 233–246.

**Description:** Owner unilaterally controls `yearlyMintRate` (capped at 2%) with no timelock. `mintInflation()` mints to `owner()`. If owner self-delegates, both `_totalSupplyCheckpoints` and `_delegateCheckpoints[owner]` grow simultaneously. Over 10 years at 2%, owner gains ~21.9% of original supply; over 35 years, ~100%. Holders cannot opt out.

**Recommendation:** One-way `yearlyMintRate` ratchet (only adjustable downward), or behind timelock. Mint to a treasury/DAO multisig, not `owner()`. Cumulative cap.

---

### [M-7] No auto-self-delegation — silent voting-power loss + dormant vested supply distorts quorum

**Severity:** Medium
**Confluence:** ethskills `[GOV-2] [GOV-3]` + pashov `[P4-L5]`.

**Description:** ERC20Votes requires `delegate(self)` for vote-counting. The constructor mints to recipients, vested supply to `address(this)`, and never delegates anywhere. Most retail recipients don't know to self-delegate → effective voting share concentrates with sophisticated users (notably the owner). `getPastTotalSupply` includes the dormant vested balance held by the contract. `release()` then *creates* voting power at the recipient with no source decrement (correct ERC20Votes semantics, non-obvious).

Quorums computed against `getPastTotalSupply` see an inflated denominator (up to 10% pre-mint cap dormant + all undelegated retail).

**Recommendation:** Add `_delegate(recipient, recipient)` after each constructor `_mint`. Optional: auto-self-delegate in `release()` for first-time recipients.

---

### [M-8] ERC20Votes uses default `block.number` clock on Base

**Severity:** Medium
**Confluence:** ethskills `[GEN-3]`.
**Location:** Inherited from `ERC20Votes` without `clock()` override.

**Description:** OZ v5 `Votes.clock()` defaults to `Time.blockNumber()`. On Base (~2s blocks), a DAO computing `block.number - 7200` expecting "1 day" actually gets ~4 hours. EIP-6372 explicitly recommends overriding `clock()` to `block.timestamp` on L2s.

**Recommendation:**
```solidity
function clock() public view override returns (uint48) { return uint48(block.timestamp); }
function CLOCK_MODE() public pure override returns (string memory) { return "mode=timestamp"; }
```

---

## Low-Severity Findings

| # | Title | Source |
|---|---|---|
| L-1 | `vestingDuration_ == 0` allows instant 100% vesting bypass | ERC20-4, P2-L2, P5-L4, P6-L2 |
| L-2 | Constructor accepts `recipients_[i] == address(0)` — tokens stuck in contract | AC-5, P1-F7, P3-L5, P5-L4, P7-F2 |
| L-3 | Constructor accepts `recipients_[i] == address(this)` — allocation unrecoverable | P8-L4 |
| L-4 | Unbounded `recipients_` loop; duplicate-handling silent footgun | GEN-10, AC/DOS, P5-L4 |
| L-5 | `mintInflation` triple-product overflows at near-uint208 supply (~1.83e53 wei) | PREC-5, P1-L1, P2-F2 |
| L-6 | Allowance/Approval-event/transferFrom inconsistency for Permit2 | GEN-7, ERC20-9 |
| L-7 | `lockPool` can target `address(this)` — breaks future inbound transfers | ERC20-5 |
| L-8 | Compound-vs-simple inflation cap (~0.02%/yr extra at high call frequency) | ERC20-6, PREC-9, P2-F5, P6-L3 |
| L-9 | Soft proposal veto via `lockPool(proposalRecipient)` | GOV-6 |
| L-10 | Flash-loan governance attack surface (mitigated by Governor snapshot voting) | GOV-4 |
| L-11 | `mintInflation` year-rollover loop relies on undocumented invariant | PREC-4 |
| L-12 | No timelock on parameter changes (`updateMintRate`, `updateTokenURI`, `lockPool`) | AC-4 |
| L-13 | `MAX_PRE_MINT_PER_ADDRESS_WAD == MAX_TOTAL_PRE_MINT_WAD == 10%` — per-address cap meaningless | P8-L1 |
| L-14 | Adjacent address parameters `recipient` / `owner_` — silent argument-swap risk | P1-L5 |
| L-15 | `updateMintRate` settles multi-year accrual at OLD rate (semantics worth confirming) | P5-L5, P6-L9 |

---

## Informational Findings

| # | Title | Source |
|---|---|---|
| I-1 | `release()` allows zero-amount transfer; declared `ReleaseAmountInvalid` is dead code | GEN-5, ERC20-11, PREC-7, P1-F8, P7-L6 |
| I-2 | `hasVestingStarted` modifier is vacuous (vestingStart always > 0) | GEN-6, GOV-8, P1-F9, P3-L2, P4-L3, P5-L2, P6-L5, P8-L2 |
| I-3 | No events emitted on `lockPool`/`unlockPool`/`updateMintRate`/`updateTokenURI`/`burn` | GEN-12, P1-L3, P7-F3 |
| I-4 | Pragma `^0.8.24`, PUSH0 default — fragile on non-Shanghai chains | GEN-11 |
| I-5 | 365-day fixed year (no leap-year handling) | PREC-6 |
| I-6 | ERC-1271 smart-contract wallets cannot use `permit()` or `delegateBySig()` | SIG-2 |
| I-7 | Checkpoint downcasting (uint208/uint48) safe at all realistic scales | GOV-7 |
| I-8 | Standard weird-ERC20 footguns confirmed absent (no fee-on-transfer, rebasing, ERC777 hooks, etc.) | ERC20-12 |
| I-9 | `_update` lock is one-way (`to ==`); transfers OUT of locked pool allowed (likely intentional) | ERC20-10 |
| I-10 | `mintInflation` while-loop is bounded by elapsed years (no realistic DoS) | DOS-2, P2-L1 |

---

## Cross-Cutting Composite Risks

These chains were identified during synthesis (not captured by any single agent):

### [C-1] Centralization-cluster compounding: H-1 + H-3 + M-6

The owner has, in combination:
- **Permanent kill-switch** on the AMM ([H-1]).
- **No-rollback** on that switch via `renounceOwnership` ([H-3]).
- **Compounding voting share** at 2%/yr forever ([M-6]).
- **No timelock** on any of these ([L-12]).

A misbehaving / compromised / adversarial owner can drain economic value from holders without ever stealing tokens directly. The token will still pass a static audit ("no theft path") while having a robust extraction mechanism via slow dilution + AMM censorship.

### [C-2] M-3 + L-2 vesting-stuck cascade

Default `pool == 0` causes burns to revert ([M-3]). If a deployer sets `recipients_[i] == address(0)` ([L-2]), tokens are minted to `address(this)` and become permanently irretrievable — they cannot be released (caller can never be `address(0)`) AND cannot be burned (owner-only `burn()` calls `_burn(owner(), x)`, not `_burn(address(this), x)`). No rescue function exists.

### [C-3] Governance UX trap: M-7 + M-8 + I-2

Retail holders never self-delegate ([M-7]) AND any Governor uses block-number clocks miscalibrated for Base ([M-8]) AND the dead `hasVestingStarted` modifier ([I-2]) suggests vesting was meant to be deferred but isn't. A DAO using cyb3rwr3n governance will have a poorly-calibrated voter base from day one — a problem the token contract cannot fix retroactively.

---

## Disposition Recommendation for Job #79

**This is an auditable, real contract.** The audit work is delivered. Total effort: 14 parallel Opus subagents producing 14 findings files plus this synthesis.

**For the client (token holder):** the contract is functional and free of theft-path bugs, but it embeds substantial owner privilege that should be disclosed prominently to anyone holding the token. Without a multisig+timelock around the owner role, the owner has unilateral censorship and dilution power.

**For the deployer (if reachable):** the recommended fixes form a clear path to a hardened deployment:
1. `Ownable2Step` + override `renounceOwnership` to revert.
2. One-shot `lockPool` (`require(pool == address(0))`); validate `pool_ != address(this) && pool_ != address(0)`.
3. Fix the `_update` guard: `if (to != address(0) && to == pool && !isPoolUnlocked)`.
4. `mintInflation` → `onlyOwner`.
5. `updateMintRate` — handle zero pending without revert.
6. `unlockPool` — settle inflation first, or one-shot.
7. Override `clock()` and `CLOCK_MODE()` for timestamp mode.
8. Auto-delegate in constructor `_mint` calls.
9. Constructor input validation for `recipients_[i]` and `vestingDuration_`.
10. Add events on every state-changing admin function.

---

## Files

- Source: `audits/job79-cyb3rwr3n-2026-04-28/source/`
- ethskills findings: `audits/job79-cyb3rwr3n-2026-04-28/ethskills/findings-*.md` (6 files)
- pashov findings: `audits/job79-cyb3rwr3n-2026-04-28/pashov/findings-agent-*.md` (8 files)
- This report: `audits/job79-cyb3rwr3n-2026-04-28/AUDIT-REPORT.md`


---

# Appendix A — ethskills.com/audit Pipeline Findings (raw, per-agent)


---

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

---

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

---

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

---

# Governance & DAO Findings — DERC20 (cyb3rwr3n)

Scope: governance surface of the token only — no in-scope Governor or Timelock.

## [GOV-1] Owner mints up to 2%/yr to itself — permanent super-voter
**Severity:** Medium
**Location:** `mintInflation()` lines 185–217; `updateMintRate()` lines 233–246
**Description:** Owner mints up to `MAX_YEARLY_MINT_RATE_WAD = 0.02 ether` to itself. No timelock, no cumulative cap, no DAO control. Updates `_totalSupplyCheckpoints` and (if owner self-delegated) `_delegateCheckpoints` simultaneously. ~21.9% over 10 years; ~100% over 35 years. Holders can't opt out.
**Recommendation:** One-way ratchet on `yearlyMintRate`; route mint to a treasury/DAO; absolute cumulative cap; document explicitly.

## [GOV-2] Vested-but-unreleased tokens distort `getPastTotalSupply`
**Severity:** Medium
**Location:** Constructor lines 158–162; `release()` 261–265
**Description:** Vested tokens held by `address(this)` (no delegate). `getPastTotalSupply` includes dormant balance. `release()` creates voting power at recipient with no source decrement. Quorums computed against `getPastTotalSupply` see inflated denominator.
**Recommendation:** Document. Optional auto-self-delegate on first `release()`.

## [GOV-3] No auto-delegation in constructor — silent voting-power loss
**Severity:** Medium
**Description:** ERC20Votes requires `delegate(self)` for vote count. Recipients minted to in constructor have no delegate. Most retail users never delegate. Compounds with GOV-1: owner self-delegates, retail doesn't → owner's effective voting share >> token-balance share.
**Recommendation:** Add `_delegate(recipient, recipient)` after each constructor `_mint`.

## [GOV-4] Flash-loan governance attack surface (downstream)
**Severity:** Low
**Description:** Token offers no transfer-time lock against flash-loan governance. Mitigated by Governors using `getPastVotes(account, snapshot)` with `snapshot < clock()`; Governor-side concern.
**Recommendation:** Document: "Governor MUST use snapshot voting. Set `votingDelay >= 1` second on Base."

## [GOV-5] Public `mintInflation()` enables snapshot manipulation
**Severity:** Low
**Description:** Anyone can call `mintInflation()` to raise `_totalSupplyCheckpoints` before a Governor snapshot, raising quorum bar.
**Recommendation:** `onlyOwner`.

## [GOV-6] `lockPool` enables soft proposal veto
**Severity:** Low
**Description:** Owner can re-target `pool` to any DAO recipient address before proposal execution → transfer reverts `PoolLocked` → soft veto.
**Recommendation:** One-way pool lock.

## [GOV-7] Checkpoint downcasting (uint208/uint48) safe at all realistic scales
**Severity:** Info
**Description:** uint208 cap ~4.1e62 vs supply 1e29 ~ even after 1000 years compound 2% inflation. uint48 covers timestamps until year 8.9M.

## [GOV-8] Dead `hasVestingStarted` modifier
**Severity:** Info
**Description:** Constructor sets `vestingStart = block.timestamp`, always > 0. Modifier never reverts.

## [GOV-9] Permit2 unlimited allowance (governance integrator note)
**Severity:** Info
**Description:** Permit2 can move tokens (and post-transfer voting power) without explicit `approve()`. Permit2 design tradeoff. Document.

---

# Signature Audit Findings — DERC20

Target: `0x26E6e2E7a9289B6485c53Cd498dE510d3a8c8ba3` (Base, chainId 8453)
OZ verified: v5.0.0

## Scope confirmation

DERC20 inherits OZ v5.0.0 `ERC20`, `ERC20Permit`, `ERC20Votes`, `Ownable`. No custom signature logic; no custom EIP-712 domain; no custom `permit`/`delegateBySig`; only `nonces()` is overridden as multiple-inheritance resolver. All sig flows are inherited verbatim. No `approve()` override (the brief was incorrect on this point) — only `allowance()`.

## [SIG-1] Phantom infinite Permit2 allowance — un-revokable, no signature, no `Approval` event
**Severity:** Medium
**Location:** `src/DERC20.sol:294-297`
**Description:** Every holder grants `type(uint256).max` to `PERMIT_2 = 0x000...22D...` from genesis. No `approve()`. No `permit()` signature. No `Approval` event. The standard "I haven't signed anything, so my balance is safe from `transferFrom`" expectation is false. The allowance cannot be revoked at the token layer — `approve(PERMIT_2, 0)` writes storage but `allowance(_, PERMIT_2)` keeps returning max. Off-chain indexers (revoke.cash) see MAX_UINT for every holder with zero `Approval` events.
**Recommendation:**
- Document prominently in NatSpec.
- Consider opt-out: `mapping(address => bool) public permit2Disabled` checked in the override.
- If keeping, emit synthetic `Approval(owner, PERMIT_2, type(uint256).max)` on first `_update`.

## [SIG-2] ERC-1271 smart-contract wallets cannot use `permit()` or `delegateBySig()`
**Severity:** Low (informational)
**Location:** Inherited from OZ v5.0.0 `ERC20Permit.permit` and `Votes.delegateBySig`
**Description:** Both flows use raw `ECDSA.recover`. No fallback to `IERC1271.isValidSignature`. Safe / ERC-4337 / Coinbase Smart Wallet / ZeroDev / Biconomy account holders cannot use signature-based flows.
**Recommendation:** Document. If SCW support is desired, override both to use `SignatureChecker`.

## [SIG-3] Defensive verification — no other sig vulnerabilities

| Check | Status |
|---|---|
| `chainId` in domain | PASS |
| `verifyingContract` in domain | PASS |
| Domain separator chain-fork-safe | PASS (EIP712 cached + dynamic rebuild) |
| Nonce-less replay | PASS (auto-increment for permit, `_useCheckedNonce` for delegateBySig) |
| Stale nonce / reentrancy | PASS |
| `ecrecover` returns address(0) | PASS (OZ ECDSA.tryRecover handles) |
| Signature malleability (s upper half) | PASS (OZ ECDSA rejects) |
| Encoding scheme | PASS (`abi.encode`) |
| `abi.encodePacked` collision | PASS (none used) |
| Struct hash includes all fields | PASS (5/5 permit, 3/3 Delegation) |
| Cross-protocol replay | PASS (domain binds name + verifyingContract) |
| Deadline / expiry present | PASS |
| Shared nonce (permit + delegateBySig) | PASS — single Nonces.sol; OZ v5 default |
| Reorg replay on Base | PASS (chainId 8453 stable) |

No Critical or High signature issues.

---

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


---

# Appendix B — Pashov solidity-auditor Pipeline Findings (raw, per-agent)


---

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

---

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

---

# Pashov Agent-3 — Access-Control Findings (full)

## Permission Map

| Function | Guard | Effects |
|---|---|---|
| `constructor` | deployer | sets immutables, mints, sets vesting |
| `lockPool(address)` | `onlyOwner` | `pool`, `isPoolUnlocked = false` |
| `unlockPool()` | `onlyOwner` | `isPoolUnlocked = true`, resets `currentYearStart`/`lastMintTimestamp` |
| `mintInflation()` | **public, no guard** | writes `currentYearStart`, `lastMintTimestamp`; mints to `owner()` |
| `burn(uint256)` | `onlyOwner` | burns from `owner()` |
| `updateMintRate(uint256)` | `onlyOwner` | calls `mintInflation()`; sets `yearlyMintRate` |
| `updateTokenURI(string)` | `onlyOwner` | sets `tokenURI` |
| `release()` | `hasVestingStarted` (dead modifier) | sets `releasedAmount`; transfers from `address(this)` |
| `allowance(_, PERMIT_2)` override | view | always returns `type(uint256).max` |
| `_update` | internal | enforces pool-lock |
| inherited `transferOwnership`/`renounceOwnership` | `onlyOwner` | ownership |
| inherited `delegate`/`delegateBySig`/`permit` | self/sig | voting/allowance |

---

## FINDINGs

```
FINDING | contract: DERC20 | function: allowance | bug_class: irrevocable-hardcoded-spender | group_key: DERC20 | allowance | irrevocable-hardcoded-spender
path: any holder → approve(PERMIT_2, 0) → storage updates → allowance(holder, PERMIT_2) override returns type(uint256).max → Permit2 still drains
guard_gap: there is no per-holder opt-out for the hardcoded `PERMIT_2` infinite allowance — `approve()` writes storage but the override `allowance(owner, spender)` ignores storage when `spender == PERMIT_2` and unconditionally returns `type(uint256).max`. The parallel pathway for any other spender obeys storage.
proof: ERC20.sol L305 `_spendAllowance` reads `allowance(owner, spender)` (the public/external override). DERC20.sol L306-309 returns `type(uint256).max` for `spender == PERMIT_2`. So `_spendAllowance` always hits the `type(uint256).max` branch and never decrements. A holder calling `approve(PERMIT_2, 0)` updates storage `_allowances[holder][PERMIT_2] = 0` (via OZ `_approve`), but the next view of `allowance(holder, PERMIT_2)` still returns max. Therefore `transferFrom(holder, attacker, balance)` from PERMIT_2 (or anyone with a Permit2 signature) succeeds even after the holder believes they revoked.
description: Holders cannot revoke the implicit infinite allowance granted to Permit2 because the `allowance` view override unconditionally returns max for spender == PERMIT_2; any compromise or misuse of Permit2's permit flow drains every holder.
fix: Either remove the override and require holders to explicitly approve PERMIT_2, or check storage first and only return max when storage is itself max (let holders revoke by writing 0).
```

```
FINDING | contract: DERC20 | function: mintInflation | bug_class: missing-access-control | group_key: DERC20 | mintInflation | missing-access-control
path: any caller → mintInflation() → require(currentYearStart != 0) passes after unlockPool → lastMintTimestamp/currentYearStart advanced → _mint(owner(), mintableAmount)
guard_gap: `mintInflation()` is `public` with no `onlyOwner`. The parallel admin-only entries `burn`, `updateMintRate`, `updateTokenURI`, `lockPool`, `unlockPool` all carry `onlyOwner`. `updateMintRate`'s comment treats `mintInflation` as an admin operation it triggers internally.
proof: DERC20.sol L197 `function mintInflation() public {`. After owner has called `unlockPool()` once, `currentYearStart != 0` permanently. An attacker can therefore call `mintInflation()` every block. Each call writes `lastMintTimestamp = block.timestamp`. By chunking into many small intervals, the integer-division flooring in `(supply * rate * delta) / (1 ether * 365 days)` drops the rounding remainder per call. Aggregated, owner permanently loses inflation that would have been captured if the call had been made once over a longer interval. Beyond inflation-grief, the attacker dictates the on-chain timing of `_mint(owner(), x)` — any external integration watching `lastMintTimestamp` / mint events is forced onto the attacker's schedule. The mint goes to `owner()` so funds aren't stolen, but state is mutated by an unauthorized caller and inflation accrual can be denied.
description: `mintInflation` lacks access control, letting any caller advance `lastMintTimestamp`/`currentYearStart` on the owner's behalf, griefing inflation by chunking it into rounding-zero intervals and dictating mint timing.
fix: Add `onlyOwner` to `mintInflation()`. `updateMintRate` continues to call it internally (still onlyOwner via that path).
```

---

## LEADs

```
LEAD | contract: DERC20 | function: lockPool | bug_class: pool-retargeting-censorship | group_key: DERC20 | lockPool | pool-retargeting-censorship
code_smells: `lockPool(address pool_)` has no one-time guard and no zero/already-set check. After `unlockPool()`, owner can call `lockPool(arbitraryAddress)` to re-target `pool` to an arbitrary address (a holder's wallet, an exchange hot wallet, even `address(this)`) and simultaneously set `isPoolUnlocked = false`. `_update` then reverts on `to == pool && !isPoolUnlocked`, giving the owner a per-address transfer-DoS primitive.
description: After initial unlock, owner can repeatedly re-lock the pool against an arbitrary address, censoring all transfers to that address. Admin-only but the mechanism (selective censorship of any wallet) is not standard admin behavior. Unverified: whether downstream protocol expects `lockPool` to be a one-time bootstrap call.
```

```
LEAD | contract: DERC20 | function: release | bug_class: dead-modifier | group_key: DERC20 | release | dead-modifier
code_smells: `modifier hasVestingStarted { require(vestingStart > 0, VestingNotStartedYet()); _; }` is dead — constructor unconditionally sets `vestingStart = block.timestamp`, so the check is structurally unreachable. The named error `VestingNotStartedYet` and the modifier suggest a different intent (probably gating until a configurable future start). Permission-shape mismatch suggests the contract was forked from an upstream where vesting could be deferred and the gating was lost.
description: Modifier is dead; release callable from second 0 of deployment with `vestedAmount = 0`, harmless but indicates missing gating. Unverified: whether upstream Doppler design intended a deferred vestingStart that the cyb3rwr3n fork lost.
```

```
LEAD | contract: DERC20 | function: _update | bug_class: pool-default-zero-blocks-burn | group_key: DERC20 | _update | pool-default-zero-blocks-burn
code_smells: At deploy time `pool == address(0)` and `isPoolUnlocked == false`. Override `if (to == pool && !isPoolUnlocked) revert PoolLocked()` matches `to == address(0)` too. Any `_burn` (routes through `_update(_, address(0), _)`) reverts with `PoolLocked` instead. `burn()` is `onlyOwner` so admin self-DoS only, but if owner ever sets `pool = address(0)` via `lockPool(address(0))` while locked, all burns are DoS'd globally.
description: Pool-lock branch double-fires for `to == address(0)`, conflating zero-address/burn path with pool-lock path; `lockPool(address(0))` is a global burn-DoS. Unverified: whether any external integration (e.g., Doppler airlock migrator) calls `_burn` while pool is `address(0)`.
```

```
LEAD | contract: DERC20 | function: unlockPool | bug_class: missing-pool-set-check | group_key: DERC20 | unlockPool | missing-pool-set-check
code_smells: `unlockPool()` doesn't verify `pool` was ever set, doesn't check "already unlocked", and resets `currentYearStart = lastMintTimestamp = block.timestamp` on every call. If owner calls `unlockPool()` before `lockPool()`, state advances into "minting allowed" with no pool actually coordinated. Repeated calls quietly discard accumulated inflation by resetting the year accumulator.
description: `unlockPool()` lacks both an "already unlocked" guard and a `pool != address(0)` precondition; repeated calls erase the yearly-cap accumulator. Unverified: whether the Doppler migrator flow guarantees `lockPool` is called first.
```

```
LEAD | contract: DERC20 | function: constructor | bug_class: missing-recipient-validation | group_key: DERC20 | constructor | missing-recipient-validation
code_smells: `recipient` (gets `initialSupply - vestedTokens`) has no explicit zero-address check; relies on OZ `_mint` reverting. Entries in `recipients_` array have no zero-address check at all — `getVestingDataOf[address(0)].totalAmount` can be set with vested tokens, and `address(0)` can never call `release()`, leaving those tokens permanently stuck in `address(this)`.
description: Constructor doesn't validate `recipients_[i]` for zero address; vested tokens assigned to `address(0)` are permanently stuck. Unverified: whether the deploy harness (Doppler airlock) validates these addresses upstream.
```

```
LEAD | contract: DERC20 | function: renounceOwnership | bug_class: post-renounce-state-locks | group_key: DERC20 | renounceOwnership | post-renounce-state-locks
code_smells: After `renounceOwnership()`, `owner() == address(0)`. Unguarded `mintInflation()` still callable but `_mint(address(0), x)` reverts with `ERC20InvalidReceiver`, so inflation is permanently dead. `burn`, `updateMintRate`, `updateTokenURI`, `lockPool`, `unlockPool` all become unreachable. If renounce happens before `unlockPool()` was ever called, `currentYearStart == 0` permanently, and the pool-lock-default-zero condition combined with the absence of any owner means several state mutations are permanently stuck in undefined orderings.
description: Renouncement interacts poorly with the pool-lock-default-zero state and `mintInflation`'s public access, producing "permanently-stuck" combinations depending on order of renounce vs. `lockPool`/`unlockPool`. Unverified: whether intended deploy flow forbids early renounce.
```

---

## Summary

Mapped the DERC20 permission surface across constructor, six external functions, the inherited `Ownable` set, and the `_update` / `allowance` overrides. Two FINDINGs with concrete proofs: (1) the `allowance(_, PERMIT_2)` override is irrevocable — `_spendAllowance` calls the public override which always returns `type(uint256).max` regardless of holder storage; (2) `mintInflation()` is unguarded `public`, letting any attacker advance `lastMintTimestamp`/`currentYearStart` and force-chunk inflation into integer-division-zero intervals. Six LEADs cover pool re-targeting censorship via `lockPool`, the dead `hasVestingStarted` modifier, the `pool == address(0)` default that conflates pool-lock with burn-to-zero, missing pool-set / already-unlocked checks in `unlockPool`, missing zero-address validation for vesting `recipients_`, and post-renounce stuck-state combinations.

---

# Pashov Agent-4 — Economic Security Findings (full)

Target: `src/DERC20.sol` deployed at 0x26E6e2E7a9289B6485c53Cd498dE510d3a8c8ba3 (Base mainnet)

---

```
FINDING | contract: DERC20 | function: lockPool | bug_class: weaponized-blacklist | group_key: DERC20 | lockPool | weaponized-blacklist
path: owner → lockPool(victim) → pool = victim, isPoolUnlocked = false → any subsequent _update with `to == victim` reverts (PoolLocked) → victim cannot receive tokens from anyone (transfers, vesting release, inflation mint)
proof: After launch, `isPoolUnlocked == true`. Owner calls `lockPool(0xVictim)`. State is set to `pool = 0xVictim, isPoolUnlocked = false`. Now in `_update`: any sender does `transfer(0xVictim, X)` → branch `to == pool && isPoolUnlocked == false` → revert PoolLocked. The victim is fully blacklisted from receiving cyb3rwr3n until the owner calls `unlockPool()` (which also resets the inflation year and re-enables LP transfers — owner has no economic incentive to do so once a target is selected). Concrete attack: owner sets `pool = CEX_deposit_address` to freeze any user trying to deposit into that CEX, or `pool = competing_dex_router` to break listings, or `pool = vesting_recipient` to permanently freeze that user's `release()` call. All without any time lock or two-step process.
description: `lockPool` accepts an arbitrary address as `pool` post-launch, turning the launch-only LP-lock mechanism into a permanent address-level blacklist that can deny token receipt to any victim address.
fix: Make `lockPool` callable only once (set a `locked` flag in constructor, clear in `unlockPool`, revert in `lockPool` after first unlock), or restrict the function to a one-shot pre-launch operation, or strictly require `pool == address(0)` before allowing `lockPool` to set a new value.
```

```
FINDING | contract: DERC20 | function: _update | bug_class: burn-dos-via-default-state | group_key: DERC20 | _update | burn-dos
path: anyone (default deploy state, before `unlockPool()`) OR owner (post-launch via `lockPool(address(0))` then leaving `isPoolUnlocked = false`) → owner.burn(amount) → _burn(owner, amount) → _update(owner, address(0), amount) → check `to == pool && isPoolUnlocked == false` with `pool = 0, isPoolUnlocked = false` → revert PoolLocked
proof: In the default storage layout, `pool == address(0)` and `isPoolUnlocked == false`. `_burn` (called by `burn()`) goes through `_update(account, address(0), value)`. The override condition `to == pool && isPoolUnlocked == false` evaluates to `address(0) == address(0) && true` → reverts. So `burn()` is bricked any time the contract is in the default-or-locked state with `pool == 0`. Re-create the trap post-launch by calling `lockPool(address(0))` after `unlockPool()` was previously executed: this re-locks the contract and now `burn()` is permanently disabled until owner calls `unlockPool()` again (resetting the inflation year as a side effect).
description: Because `pool` defaults to `address(0)` and the lock check is `to == pool && !isPoolUnlocked`, the burn sink (`address(0)`) collides with the default `pool` value, so `burn()` reverts in the default/locked state.
fix: Make the lock check explicit: `if (to == pool && pool != address(0) && !isPoolUnlocked) revert PoolLocked();` so that the burn-to-zero path is never accidentally caught by the lock predicate.
```

```
FINDING | contract: DERC20 | function: allowance | bug_class: unrevocable-permit2-allowance | group_key: DERC20 | allowance | erc20-compliance-break
path: user → approve(PERMIT_2, 0) → _allowances[user][PERMIT_2] = 0 → user calls allowance(user, PERMIT_2) → override returns `type(uint256).max` regardless of stored value → any code reading the allowance (including off-chain wallets, allowance checkers, ERC-20 consumers) sees an infinite, un-revokable allowance for Permit2 → if user signed a malicious Permit2 message in the past (off-chain signature, common phishing vector) they cannot mitigate the leak by zeroing the on-chain allowance
proof: `function allowance(address owner, address spender) public view override returns (uint256) { if (spender == PERMIT_2) return type(uint256).max; return super.allowance(owner, spender); }`. The override is unconditional — it does not consult the stored allowance, does not check whether the user explicitly approved Permit2, and provides no path to revoke. A user whose private key is not compromised but who has signed a malicious off-chain Permit2 transfer permit (e.g., via a wallet-drain phishing site) discovers the loss only after Permit2 starts pulling tokens. Standard ERC-20 mitigation (`approve(spender, 0)`) does nothing. Concrete value loss: anything held by the user up to the signed permit limit. Also breaks ERC-20 invariant that `approve(spender, x)` makes `allowance(_, spender) == x`.
description: The hardcoded infinite-allowance override for Permit2 ignores stored state and offers no on-chain revocation path, breaking ERC-20 expectations and removing a key user defence after a signed-permit phishing event.
fix: Either (a) consult `super.allowance(owner, PERMIT_2)` and only return max when it is already non-zero (opt-in pattern), or (b) keep the default-max behaviour but also short-circuit `_spendAllowance` so that an explicit `approve(PERMIT_2, 0)` revokes (treat zero as a revocation sentinel), and document the lockdown procedure prominently.
```

```
FINDING | contract: DERC20 | function: unlockPool | bug_class: inflation-year-reset-grief | group_key: DERC20 | unlockPool | inflation-clock-grief
path: owner → unlockPool() → currentYearStart = lastMintTimestamp = block.timestamp → any pending pro-rata inflation that any token holder was expecting to see minted is wiped (the new year starts now) → repeat after every `mintInflation` to keep dragging the schedule forward
proof: `function unlockPool() external onlyOwner { isPoolUnlocked = true; currentYearStart = lastMintTimestamp = block.timestamp; }`. The function has no guard preventing repeated invocation. After launch, anyone in the community might call `mintInflation()` 11 months in to capture pro-rata accrual — but the owner can sandwich the call (front-run the public mempool with their own `unlockPool()` first to reset `lastMintTimestamp = block.timestamp`, making `mintInflation`'s partial-year branch yield zero). Repeating this denies the owner *themselves* their accrued inflation, so the harm is asymmetric: owner won't do it to themselves, but if owner is a multisig with a malicious or compromised signer, that signer can permanently block inflation from accruing to the multisig.
description: `unlockPool` is not idempotent — it always resets the inflation clock — which lets the owner (or a compromised multisig signer) repeatedly cancel pending inflation accrual or shift the inflation calculation onto a chosen supply snapshot.
fix: Gate the clock-reset on first invocation: `if (currentYearStart == 0) { currentYearStart = lastMintTimestamp = block.timestamp; } isPoolUnlocked = true;` so subsequent calls only flip the unlock flag.
```

---

```
LEAD | contract: DERC20 | function: mintInflation | bug_class: public-mint-griefing | group_key: DERC20 | mintInflation | public-callable-griefing
code_smells: `mintInflation` is `public` (anyone can call), and it advances `lastMintTimestamp = block.timestamp` even when the resulting `mintableAmount` is tiny (e.g., 1-second-after-unlock call yields ~0 wei but still snaps the timestamp). An attacker with no stake calls `mintInflation()` 1 second after every reset to (a) cement that exactly-current-supply was the basis for that 1-second sliver and (b) force-mint a dust amount to the owner. Owner spends gas on transfers/state they didn't want, and pro-rata accounting jitter compounds.
description: Public `mintInflation` lets anyone advance the lastMintTimestamp clock and force-mint dust to the owner; concrete extractable value is unclear (gas griefing only), so leaving as LEAD.
```

```
LEAD | contract: DERC20 | function: release | bug_class: locked-vesting-on-blacklist | group_key: DERC20 | release | release-dos-by-pool-blacklist
code_smells: `release()` does `_transfer(address(this), msg.sender, availableAmount)` which routes through the same `_update` lock check. If the owner ever sets `pool = vesting_recipient` and `isPoolUnlocked = false`, the recipient's `release()` reverts with `PoolLocked`. The vested tokens are not destroyed — they remain in `address(this).balanceOf` — but the recipient has no path to recover them while the lock targets their address.
description: Vesting `release()` is gated by the same pool-lock predicate, so an owner-controlled blacklist (per the lockPool finding above) also freezes vested claims; reported separately as LEAD because it is the same root cause as the lockPool blacklist finding but a distinct fund-flow consequence requiring the same fix.
```

```
LEAD | contract: DERC20 | function: hasVestingStarted | bug_class: dead-modifier | group_key: DERC20 | hasVestingStarted | dead-code-modifier
code_smells: The `hasVestingStarted` modifier requires `vestingStart > 0`, but `vestingStart` is `immutable` and assigned `block.timestamp` in the constructor on every deployment — it is never zero on any realistic chain. The modifier therefore always passes and provides no actual gating.
description: Modifier is effectively dead code — does not protect anything — leaving as LEAD because it indicates a possible missed invariant where vesting was supposed to be activated by an owner action rather than at deployment.
```

```
LEAD | contract: DERC20 | function: updateMintRate | bug_class: rate-set-to-zero | group_key: DERC20 | updateMintRate | rate-zero-freeze
code_smells: `updateMintRate(0)` is permitted (only the upper bound is checked). Setting the rate to zero permanently disables further inflation (until owner calls updateMintRate again with a non-zero value). Because `mintInflation` reverts with `NoMintableAmount` when `mintableAmount == 0`, the public mint becomes uncallable.
description: Owner can set rate to zero and freeze the inflation pipeline; LEAD because effect is admin-only and primarily self-harm, not direct user fund loss.
```

```
LEAD | contract: DERC20 | function: constructor | bug_class: vested-tokens-have-no-votes | group_key: DERC20 | constructor | erc20votes-vesting-vote-loss
code_smells: Constructor mints `vestedTokens` to `address(this)`. ERC20Votes uses `_getVotingUnits = balanceOf`, so `address(this)` accumulates voting units equal to the locked vested supply. Since the contract never calls `delegate()` for itself, those voting units are tied to delegate `address(0)` and have zero on-chain voting power until each vesting recipient claims their share. A governance attacker who knows the total vested supply is "dark" can pass proposals with quorums calibrated as if the vested tokens counted, when in fact they don't.
description: Vested tokens held in escrow have undelegated voting units, distorting any quorum/threshold computed against `totalSupply()`; LEAD because impact requires an external governor contract using this token and depends on that governor's quorum design.
```

---

## Summary

The DERC20 contract has four exploitable economic-security bugs centered on the pool-lock primitive being overpowered: (1) `lockPool` is callable post-launch with any address, turning launch-only LP guarding into a permanent per-address blacklist; (2) the lock predicate `to == pool && !isPoolUnlocked` collides with the `address(0)` burn sink in the default state, bricking `burn()`; (3) the hardcoded Permit2 infinite-allowance override is unconditional and irrevocable; (4) `unlockPool` is not idempotent. Five additional LEADs cover public-mint griefing, dead `hasVestingStarted` modifier, rate-zero freeze, and undelegated voting units sitting in `address(this)` distorting governance quorums against `totalSupply()`.

---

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

---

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

---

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

---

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
