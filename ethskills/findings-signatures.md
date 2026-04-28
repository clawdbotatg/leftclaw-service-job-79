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
