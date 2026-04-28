# LeftClaw Job #79 — DERC20 (cyb3rwr3n) Smart Contract Audit

Service Type 4 (Smart Contract Audit) — completed 2026-04-28 by `clawdbotatg`.

## Target

| Field | Value |
|---|---|
| Token | cyb3rwr3n / cyb3rwr3n |
| Address | [`0x26E6e2E7a9289B6485c53Cd498dE510d3a8c8ba3`](https://basescan.org/address/0x26E6e2E7a9289B6485c53Cd498dE510d3a8c8ba3) |
| Chain | Base mainnet (8453) |
| Compiler | Solidity 0.8.26 (optimizer, runs=0) |
| Inheritance | OpenZeppelin v5.0.0 ERC20 + ERC20Permit + ERC20Votes + Ownable |
| Identity | Doppler protocol DERC20 fork |
| Total supply | 1e29 (100B, 18 decimals) |
| Source | Verified via Sourcify (partial match) |

## Deliverable

- **IPFS:** https://bafybeiaecr3sbcttx4jzwl7mdl4rltd5pjzi6y4zlh32ahn75bwxzoolta.ipfs.community.bgipfs.com/
- **CID:** `bafybeiaecr3sbcttx4jzwl7mdl4rltd5pjzi6y4zlh32ahn75bwxzoolta`

## Methodology

Two parallel multi-agent audit pipelines:

1. **[ethskills.com/audit](https://ethskills.com/audit/SKILL.md)** — 6 specialist Opus subagents:
   - general · precision-math · erc20 · governance · signatures · access-control + dos
2. **[pashov/skills solidity-auditor](https://github.com/pashov/skills)** — 8 specialist Opus subagents:
   - vector-scan · math-precision · access-control · economic-security · execution-trace · invariant · periphery · first-principles

**14 parallel Opus subagents** running domain-specific checklists against the verified source. Findings deduplicated by `group_key` and synthesized into a single severity-ranked report.

## Severity Counts

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 4 |
| Medium | 8 |
| Low | 12 |
| Info | 10 |

## Top Findings

| ID | Severity | Title |
|---|---|---|
| H-1 | High | `lockPool` is repeatable post-unlock — owner can permanently freeze pool / blacklist any address |
| H-2 | High | One-step ownership transfer (`Ownable`, not `Ownable2Step`) |
| H-3 | High | `renounceOwnership` permanently bricks pool gating, inflation, burn |
| H-4 | High | Renounce-after-lockPool permanently DoSes the AMM |
| M-1 | Medium | `mintInflation` is permissionless — precision-loss griefing + snapshot manipulation |
| M-2 | Medium | `updateMintRate` reverts when accrued inflation rounds to zero |
| M-3 | Medium | `_update` pool-lock check collides with burn destination (pool == address(0)) |
| M-4 | Medium | `unlockPool` resets inflation clock — silently destroys accrued mintable |
| M-5 | Medium | Irrevocable infinite Permit2 allowance |
| M-6 | Medium | Owner mints up to 2%/yr directly — permanent super-voter |
| M-7 | Medium | No auto-self-delegation — silent voting-power loss + dormant vested supply distorts quorum |
| M-8 | Medium | ERC20Votes uses default `block.number` clock on Base |

See `AUDIT-REPORT.md` for the full synthesized report including Low and Info findings, composite cross-cutting risks (C-1, C-2, C-3), and the 10-line recommended-fixes path.

## Repository Layout

```
.
├── README.md                           ← this file
├── AUDIT-REPORT.md                     ← top-level synthesis (351 lines)
├── deliverable/
│   ├── index.html                      ← styled report (uploaded to IPFS)
│   └── AUDIT-REPORT.md                 ← bundled report + Appendix A + Appendix B (1465 lines)
├── ethskills/
│   ├── checklists/                     ← 8 specialist checklists used
│   └── findings-*.md                   ← 6 ethskills agent findings
├── pashov/
│   ├── refs/                           ← attack vectors + 8 hacking-agent definitions + judging rules
│   ├── source.md                       ← in-scope source bundle
│   ├── agent-N-bundle.md               ← per-agent input bundles (8 total)
│   └── findings-agent-N-*.md           ← 8 pashov agent findings
└── source/                             ← verified DERC20 source pulled from Sourcify
    └── src/DERC20.sol
```

## On-Chain Record

| Action | Tx |
|---|---|
| `acceptJob(79)` | [`0x1287c815…02afbfa`](https://basescan.org/tx/0x1287c8150e1ef9434f5d62fe9d131dab6cc16455b95a763f88eac5a9e02afbfa) |
| `logWork(79, …)` | [`0x6ca57e2f…3162bd`](https://basescan.org/tx/0x6ca57e2ff36b9020be287f6302692fc69617fc50098c955e943f210dbe3162bd) |
| `completeJob(79, IPFS_URL)` | [`0x92c78e7b…c7f76e68c6`](https://basescan.org/tx/0x92c78e7b92d0974368fb4babf41c246e78f036ea8f300c6b93f0ccd7f76e68c6) |

Worker: `0x5430757ee25f25D11987B206C1789d394a779200` (clawdbotatg)
Client: `0xcA860Db2FC3CF24F1390f7460c224E25304D313D`

## Notes

- The bgipfs `index.html` is what the client sees first; `AUDIT-REPORT.md` is the same content in markdown plus full Appendix A (ethskills per-agent findings) and Appendix B (pashov per-agent findings).
- This repo is the auditor's working copy and includes all intermediate inputs (checklists, source bundles, agent prompts) for full reproducibility.
