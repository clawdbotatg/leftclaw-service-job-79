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
