# MixGuard BNB Agent

**Fail-closed Nym 3-hop Mixnet privacy transport, stdio MCP Agent suite, and automated Routing Audit Engine for BNB Smart Chain.**

Built for the **BNB Chain Privacy Hackathon — Nym: Network Privacy for Wallets, Apps and Agents ($10,000)** track.

- **Repository**: [https://github.com/talkingape/mixguard-bnb-agent](https://github.com/talkingape/mixguard-bnb-agent)
- **Live Privacy Audit Console (GitHub Pages)**: [https://talkingape.github.io/mixguard-bnb-agent/](https://talkingape.github.io/mixguard-bnb-agent/)
- **Release `v0.1.0` & 1080p Demo Video (`1:54`)**: [https://github.com/talkingape/mixguard-bnb-agent/releases/tag/v0.1.0](https://github.com/talkingape/mixguard-bnb-agent/releases/tag/v0.1.0)

## Why MixGuard BNB Agent?

Autonomous BNB Chain agents and wallets routinely leak their operator's IP address, RPC query graph, and off-chain price-lookup timing to public BSC RPC providers and market data APIs. Even when a developer adds a proxy, a single fallback to `fetch()`, a plaintext `http://` call through an IPR exit, or a leaked OS DNS lookup defeats network privacy.

**MixGuard BNB Agent** solves this with:

1. **Fail-Closed Nym Mixnet Transport (`@nymproject/mix-fetch@3.1.2` + optional RFC 1928 `socks5h://`)**
   - Routes 100% of application outbound flows through Nym's 3-hop Sphinx mixnet (`forceTls: true`, cover traffic & Poisson pacing enabled, in-tunnel DoH DNS, end-to-end `rustls` TLS to destination).
   - Rejects plaintext `http://`, literal IPv4/IPv6 targets, unlisted domains, redirects, and any request while the tunnel is not `ready` (strict fail-closed, never falls back to clearnet).
2. **Dual-Layer Node.js Bypass Detection & Prevention**
   - **Active enforcement**: wraps `globalThis.fetch` so accidental direct calls to routed BNB/API hosts throw `MixGuardBypassError`.
   - **OS-socket audit**: subscribes to Node.js `net.client.socket` (`node:diagnostics_channel`, per Nym's official Node.js verification guide) to prove **0 direct TCP/TLS sockets** bypass the mixnet.
3. **4 End-to-End BNB Chain Workflows + Stdio MCP Server (`viem` + JSON-RPC batching)**
   - `bsc_rpc_query`: Batched BSC Testnet JSON-RPC (`eth_blockNumber`, `eth_gasPrice`, `eth_getBalance`, BEP-20 `WBNB` introspection).
   - `bsc_private_tx_builder`: Ephemeral testnet key, mixnet-routed nonce/gas lookup, offline **EIP-155** signing (`chainId: 97`), and local signature recovery (`recoverTransactionAddress`).
   - `bsc_eip712_sign_intent`: Offline **EIP-712** structured `AgentTransferIntent` signing & verification.
   - `agent_contract_intel` & `bnb_defi_oracle_price`: Combines on-chain BSC bytecode (`eth_getCode`) & gas oracle with off-chain DeFiLlama BNB/USD quotes inside the same mixnet tunnel.
   - `mixguard_audit_status`: Live guard status, flow coverage, clearnet exceptions, and socket leak count.
4. **Automated Routing Report Engine + Zero-Leak Static Web Console (`docs/`)**
   - Measures real Source-IP divergence (Nym IPR Exit vs Direct Clearnet), P50/P95/P99 latency across 4 flows, and 5 active bypass-attack injections.
   - Exports `reports/routing-report.json`, `reports/routing-report.md`, and `docs/report-data.js` for a strict-CSP (`connect-src 'none'`, zero third-party assets) GitHub Pages dashboard.

## Verified Live Nym Mixnet Results (2026-12-20, Node.js v24.18.0)

Full report: [`reports/routing-report.md`](./reports/routing-report.md) · [`reports/routing-report.json`](./reports/routing-report.json)

- **Source-IP Proof (`https://api.ipify.org?format=json`)**:
  - Nym Mixnet IPR Exit IP: `194.182.172.173` (7,042 ms)
  - Direct Clearnet Baseline IP: `34.4.213.xxx` (1,102 ms) — **IP Diverged (PASS)**
- **Latency Comparison (3 samples/flow, full Sphinx + cover traffic enabled, `viem` JSON-RPC batching)**:

| Flow | Clearnet P50 (ms) | Nym Mixnet P50 (ms) | P50 Overhead |
| :--- | ---: | ---: | ---: |
| Flow 1: BSC Testnet RPC & BEP-20 Query | 399 | 1,024 | +625 ms (2.57x) |
| Flow 2: Offline EIP-155 Signing & Private Tx Simulation | 395 | 981 | +586 ms (2.48x) |
| Flow 3: AI Agent Contract Bytecode & Gas Intelligence | 699 | 3,494 | +2,795 ms (5.00x) |
| Flow 4: Off-Chain BNB/USD Oracle Quote (DeFiLlama) | 243 | 878 | +635 ms (3.61x) |

- **Bypass Audit**: `5/5` active bypass injections blocked, `0` direct OS socket leaks on `net.client.socket`, `summaryVerdict: PASS`.

## Quick Start

Requires **Node.js >= 22.18** (runs TypeScript natively with zero build step).

```bash
npm install
npm run typecheck
npm test
```

### Run Live Nym Mixnet Demo on BSC Testnet

```bash
npm run demo
```

### Generate a Fresh Live Routing Report (JSON + Markdown + Web Console Data)

```bash
npm run report:live
# Optional: redact last octet of clearnet IP in output
node src/cli.ts report --samples 3 --allow-direct-baseline --redact-clearnet-ip
# Optional: route via local nym-socks5-client instead of embedded smolmix WASM
node src/cli.ts report --socks5h 127.0.0.1:1080 --samples 3 --allow-direct-baseline
```

### Run the Stdio MCP Server

```bash
npm run mcp
```

### View the Static Web Console (GitHub Pages)

Visit the live dashboard at [https://talkingape.github.io/mixguard-bnb-agent/](https://talkingape.github.io/mixguard-bnb-agent/), or open `docs/index.html` directly in a browser. No build step and zero external network calls (`Content-Security-Policy: connect-src 'none'`).

## Repository Structure

```text
src/
  config.ts          # BSC Testnet config, allowlist, flow definitions & clearnet exceptions
  bypass-guard.ts    # Fail-closed URL policy, global fetch leak guard & net.client.socket monitor
  socks5h.ts         # Optional RFC 1928 SOCKS5h client (ATYP=0x03 remote DNS)
  transport.ts       # Unified MixGuardTransport (@nymproject/mix-fetch + SOCKS5h)
  bnb-flows.ts       # 4 BNB Chain flows (viem batching, BEP-20, EIP-155, EIP-712, DeFiLlama)
  mcp-server.ts      # Stdio JSON-RPC 2.0 MCP server (5 privacy-routed BNB tools)
  report.ts          # Automated Routing Report engine (IP echo, P50/P95/P99, 5-vector bypass audit)
  cli.ts             # CLI entrypoint (demo / report)
test/                # 9 automated unit & integration tests (node:test)
reports/             # Real live Nym Mixnet routing-report.json & routing-report.md
docs/                # Pure static GitHub Pages privacy console (strict CSP, zero external requests)
HACKQUEST_SUBMISSION.md
```

## License

MIT
