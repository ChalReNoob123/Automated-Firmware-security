# SentinelForge Smart Contracts

This directory contains Solidity `^0.8.24` contracts for decentralized access control and immutable audit-log anchoring:

- `SentinelAccessControl.sol` — Attestation-gated RBAC (`VIEWER`, `AUDITOR`, `ANALYST`, `ADMIN`, `OWNER`), dynamic action policies, and emergency operator quarantine.
- `SentinelAuditLedger.sol` — Append-only Merkle-root commitment ledger (`anchorBlock`) ensuring raw PII, credentials, and firmware payloads are never stored on-chain.

## Runtime Status & Anchoring
- By default, SentinelForge executes an equivalent **local 5-validator Ed25519 quorum ledger & smart-contract policy VM** inside `apps/api/src/services/blockchainLedger.ts` so every commit, Merkle proof, RBAC check, and validator isolation operates with zero external gas fees or cloud keys.
- To anchor Merkle roots externally on an EVM testnet/mainnet (e.g. Sepolia, Arbitrum, Polygon, or private Besu/Hyperledger cluster), deploy both contracts with Foundry or Hardhat and configure:
  - `EVM_RPC_URL=<rpc endpoint>`
  - `SENTINEL_ACCESS_CONTRACT=<deployed SentinelAccessControl address>`
  - `SENTINEL_LEDGER_CONTRACT=<deployed SentinelAuditLedger address>`
