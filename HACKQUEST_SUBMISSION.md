# HackQuest Submission Draft — MixGuard BNB Agent

> **Track**: Nym — Network Privacy for Wallets, Apps and Agents ($10,000)  
> **Hackathon**: BNB Chain Privacy Hackathon (Dec 15, 2026 – Jan 15, 2027)  
> **Project Name**: MixGuard BNB Agent  
> **Tagline**: Fail-closed Nym 3-hop Mixnet transport, stdio MCP agent suite, and automated bypass-proof routing audit for BNB Smart Chain.

---

## 1. Required HackQuest Submission Fields (English)

### Short Description (Elevator Pitch)
MixGuard BNB Agent is a fail-closed Nym mixnet privacy layer and Model Context Protocol (MCP) agent toolkit for BNB Smart Chain. It routes 100% of on-chain BSC JSON-RPC calls and off-chain oracle APIs through `@nymproject/mix-fetch` (3-hop Sphinx mixnet with cover traffic enabled), prevents accidental clearnet leaks via dual-layer Node.js bypass enforcement, and ships an automated Routing Report engine + zero-leak static verification console.

### Problem Statement
BNB Chain wallets, bots, and AI agents leak high-value network metadata even when transactions are signed locally:
- Public BSC RPC nodes log the caller's IP address alongside every queried wallet address, BEP-20 balance, nonce lookup, and raw transaction broadcast.
- Off-chain market data APIs (e.g., DeFiLlama) observe the same operator IP milliseconds before an on-chain BSC transaction appears, enabling trivial cross-layer correlation.
- Naive proxy integrations silently fail open on disconnect, downgrade to plaintext `http://` (exposing payloads to exit nodes), or leak DNS/fetch calls around the tunnel.

### Solution & Architecture
MixGuard BNB Agent embeds `@nymproject/mix-fetch@3.1.2` (`smolmix-wasm` + `smoltcp` userspace TCP/IP + `rustls` end-to-end TLS + in-tunnel DoH DNS) underneath a strict **Fail-Closed Policy Layer** and exposes 5 ready-to-use BNB Chain MCP tools:

1. **Fail-Closed MixGuard Policy (`src/bypass-guard.ts`, `src/transport.ts`)**:
   - Enforces HTTPS-only (blocks plaintext `http://` so IPR exit nodes only see TLS ciphertext), hostname allowlisting, no literal IPv4/IPv6 bypasses, `redirect: 'error'`, and tunnel-readiness checks (`state === 'ready'`).
   - Dual-layer Node.js bypass audit: wraps `globalThis.fetch` (fail-closed enforcement throwing `MixGuardBypassError`) AND subscribes to `node:diagnostics_channel` (`net.client.socket`, following Nym's official Node.js verification pattern) to detect any direct OS TCP/TLS socket to routed hosts.
   - Also includes a zero-dependency RFC 1928 `socks5h://` (`ATYP=0x03` remote DNS) adapter (`src/socks5h.ts`) for operators running `nym-socks5-client`.
2. **BNB Chain Stack & Latency Optimization (`src/bnb-flows.ts`)**:
   - Uses `viem` (`bscTestnet`, chainId `97`) with **JSON-RPC batching (`batch: { wait: 25 }`)** so multi-read workflows (e.g., 8 concurrent RPC + BEP-20 `WBNB` calls) travel in a single HTTPS POST through the mixnet — following Nym's integration guidance to minimize sequential round trips and SURB usage.
   - Supports offline **EIP-155** transaction construction/signing with local `recoverTransactionAddress` verification, offline **EIP-712** structured `AgentTransferIntent` signing/verification, BEP-20 ABI introspection, bytecode analysis (`eth_getCode`), and off-chain DeFiLlama BNB/USD valuation.
3. **Automated Routing Report & Static Privacy Console (`src/report.ts`, `docs/index.html`)**:
   - One command (`npm run report:live`) proves Source-IP divergence via `api.ipify.org`, benchmarks 4 real BNB flows (Clearnet vs Real Nym Mixnet P50/P95/P99), injects 5 active bypass attacks, confirms `0` direct OS socket leaks, and writes `routing-report.json`, `routing-report.md`, and `docs/report-data.js`.
   - The static web console enforces `Content-Security-Policy: connect-src 'none'` with zero third-party CDNs or trackers.

### Required Four Links Checklist (Copy-Ready)
- **Project Codebase**: `https://github.com/talkingape/mixguard-bnb-agent`
- **App Website**: `https://talkingape.github.io/mixguard-bnb-agent/`
- **GitHub Release `v0.1.0` (with Demo Video MP4)**: `https://github.com/talkingape/mixguard-bnb-agent/releases/tag/v0.1.0`
- **Demo Video Asset Download (`1:54`, 1080p H.264/AAC)**: `https://github.com/talkingape/mixguard-bnb-agent/releases/download/v0.1.0/mixguard-bnb-agent-demo.mp4`
- **Video Pitch (Public YouTube/Loom URL)**: `[PUBLIC_VIDEO_URL]` *(upload `mixguard-bnb-agent-demo.mp4` to YouTube/Loom)*
- **X Post Introducing the Product**: `[PUBLISHED_X_POST_URL]` *(publish finalized post in Section 4 below)*

---

## 2. Threat Model & Network-Flow Coverage Summary

### Protected Threats
- **RPC IP-to-Address Linkage**: BSC RPC endpoints observe the Nym IPR exit IP (`194.182.172.173`), not the host IP (`34.4.213.xxx`).
- **Off-Chain / On-Chain Timing Correlation**: Both DeFiLlama price lookups and BSC Testnet RPC queries traverse the 3-hop Sphinx mixnet with Poisson pacing and cover traffic enabled.
- **Local DNS Leakage**: Hostnames resolve inside the smolmix tunnel via DoH (or remote `ATYP=0x03` in SOCKS5h mode).
- **Silent Fail-Open / Library Bypass**: Disconnected tunnels throw `TUNNEL_NOT_READY`; accidental `globalThis.fetch()` calls throw `DIRECT_FETCH_BYPASS_BLOCKED`; `net.client.socket` flags any direct OS TCP/TLS socket.

### Explicit Clearnet Exceptions
| Exception | Endpoint | Reason | Exposure & Mitigation |
| :--- | :--- | :--- | :--- |
| Nym bootstrap & entry gateway | `validator.nymtech.net/*`, `wss://<entry-gateway>:9001` | Unavoidable outer hop to discover topology and deliver Sphinx packets. | ISP sees connection to Nym, not BSC destination/payload. `forceTls: true` + 3-hop Sphinx + cover traffic enabled. |
| Local loopback IPC | `stdio` / `127.0.0.1` | Local MCP stdio pipe or optional local `nym-socks5-client`. | Never leaves loopback interface. |
| Opt-in benchmark baseline | Selected URLs only with `--allow-direct-baseline` | Required to compare Clearnet vs Mixnet IP & latency in the Routing Report. | Disabled by default in all agent/MCP operations. |

### Honest Residual Visibility (What Destinations Still See)
- BSC RPC nodes still see queried addresses, contract addresses, and signed transaction payloads (on-chain address privacy is outside this track's scope).
- Node.js `net.client.socket` monitors main-thread TCP/TLS sockets (`fetch`, `http`, `https`, `WebSocket`), not worker threads or raw UDP; production deployments should pair MixGuard with OS-level egress firewalling.

### Live Measured Telemetry Highlights (Real Nym Mixnet, 2026-12-20)
- **Tunnel**: `@nymproject/mix-fetch@3.1.2`, `forceTls=true`, `coverTraffic=true`, `poissonTraffic=true`, cold start `17,383 ms`.
- **Source-IP Proof**: Mixnet Exit `194.182.172.173` vs Clearnet `34.4.213.xxx` (**IP Diverged = PASS**).
- **4 Real Flows (P50 Clearnet → Nym Mixnet)**:
  1. `bsc_rpc_query` (8 batched BSC Testnet + WBNB BEP-20 reads): `399 ms → 1,024 ms` (`2.57x`)
  2. `bsc_private_tx_builder` (nonce + gas + offline EIP-155 sign/recover): `395 ms → 981 ms` (`2.48x`)
  3. `agent_contract_intel` (bytecode + BEP-20 + gas + DeFiLlama USD): `699 ms → 3,494 ms` (`5.00x`)
  4. `bnb_defi_oracle_price` (DeFiLlama BNB/USD): `243 ms → 878 ms` (`3.61x`)
- **Bypass Audit**: `5/5` attack injections blocked · `0` direct OS socket leaks (`net.client.socket`).

---

## 3. Demo Video (`mixguard-bnb-agent-demo.mp4`) — Published in Release `v0.1.0`

**Runtime**: `1:54.6` (`114.62s`, strictly `< 2:00`)  
**Format**: `1920x1080`, 30 fps, `H.264 High (yuv420p, +faststart)` + `AAC 48kHz stereo` English narration  
**Release Asset**: `https://github.com/talkingape/mixguard-bnb-agent/releases/download/v0.1.0/mixguard-bnb-agent-demo.mp4`

- **0:00 – 0:15 | Hook & Problem**
  - *Visual*: Title card + Architecture diagram in Web Console.
  - *Voiceover*: "AI agents on BNB Chain leak their operator's IP to every RPC node and price API they touch — and naive proxy wrappers silently fail open. Meet **MixGuard BNB Agent**: a fail-closed Nym 3-hop mixnet transport, MCP agent toolkit, and automated routing audit for BNB Smart Chain."
- **0:15 – 0:45 | Live Nym Mixnet Proof & 4 BNB Flows**
  - *Visual*: Terminal runs `npm run report:live` (or shows live run snippet sped up 2x during 17s cold start). Highlight `Websocket to ... is now open`, `IPR connected`, `Mixnet Exit IP: 194.182.172.173` vs `Clearnet Baseline IP: 34.4.213.xxx`, and warm BSC Testnet block `#149491831` / `WBNB` queries completing in `~1.0s` thanks to `viem` JSON-RPC batching.
  - *Voiceover*: "Using `@nymproject/mix-fetch` with full 3-hop Sphinx encryption and cover traffic enabled, our agent connects directly to the live Nym mixnet — no external daemon required. Look at the echo service: clearnet sees `34.4.213.xxx`, while Nym exits from `194.182.172.173`. With `viem` JSON-RPC batching, 8 BSC Testnet and BEP-20 WBNB calls complete in ~1 second warm, alongside offline EIP-155 signing, EIP-712 agent intents, and off-chain DeFiLlama pricing."
- **0:45 – 1:15 | Fail-Closed Bypass Guard & Socket Leak Audit**
  - *Visual*: Terminal runs `npm test` (9/9 PASS in <1s) and highlights the 5-vector bypass audit in `routing-report.md`, then switches to the Interactive Replay Simulator in the Web Console clicking "Direct fetch() Bypass" and "Tunnel-Down Fail-Closed".
  - *Voiceover*: "Coverage means nothing if a bug bypasses the tunnel. MixGuard enforces HTTPS-only, strict host allowlists, and fail-closed tunnel checks, wraps `globalThis.fetch`, and audits OS sockets via Node's `net.client.socket` diagnostics channel. All 5 injected bypass attacks are blocked, with zero direct socket leaks."
- **1:15 – 1:45 | Web Console, Clearnet Exceptions & Wrap-Up**
  - *Visual*: Scroll through the static Web Console (`docs/index.html`) showing the Coverage Matrix, explicit Clearnet Exceptions table, Latency P50/P95/P99 chart, and CSP Zero-Leak badge (`connect-src 'none'`).
  - *Voiceover*: "Every flow and clearnet exception is documented in an auditable JSON/Markdown report and rendered in our zero-tracker GitHub Pages console. Plug `mixguard-bnb-agent` into any MCP-compatible AI agent to give BNB Chain workflows verifiable network privacy out of the box. Thank you!"

---

## 4. X (Twitter) Launch Post Draft

> Built **MixGuard BNB Agent** for the @BNBCHAIN Privacy Hackathon (@nymproject Track) 🛡️
>
> Autonomous BNB Chain AI agents leak operator IPs to RPC nodes & price APIs. MixGuard fixes that with:
> • Fail-closed 3-hop Nym Mixnet transport (`@nymproject/mix-fetch`, cover traffic ON, in-tunnel DoH)
> • 5 stdio MCP tools for BSC (batched `viem` JSON-RPC, BEP-20, offline EIP-155 & EIP-712 signing, DeFiLlama oracle)
> • Dual-layer Node.js bypass guard (`globalThis.fetch` enforcement + `net.client.socket` OS-socket audit)
>
> Live BSC Testnet proof:
> ✅ Source IP diverged: `34.4.213.xxx` → Nym Exit `194.182.172.173`
> ✅ Warm batched BSC RPC P50: `1,024 ms` (2.57x clearnet)
> ✅ 5/5 bypass attacks blocked · 0 direct OS socket leaks
>
> Code: https://github.com/talkingape/mixguard-bnb-agent
> Live Audit Console: https://talkingape.github.io/mixguard-bnb-agent/
> #BNBChain #Nym #PrivacyHackathon #MCP #Web3Privacy
