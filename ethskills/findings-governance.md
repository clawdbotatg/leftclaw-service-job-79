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
