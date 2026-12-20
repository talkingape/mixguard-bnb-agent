import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMixGuardBnbRunner } from './bnb-flows.ts';
import { ECHO_IP_URL } from './config.ts';
import { generateRoutingReport, writeRoutingReportArtifacts } from './report.ts';
import { MixGuardTransport, type TransportMode } from './transport.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');

function parseArgs(argv: string[]) {
  const command = argv[0] ?? 'help';
  const flags = new Map<string, string | boolean>();
  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        flags.set(key, next);
        i++;
      } else {
        flags.set(key, true);
      }
    }
  }
  return { command, flags };
}

function resolveTransport(flags: Map<string, string | boolean>): MixGuardTransport {
  const socksArg = flags.get('socks5h');
  if (typeof socksArg === 'string') {
    const parsed = new URL(socksArg.startsWith('socks5') ? socksArg : `socks5h://${socksArg}`);
    return new MixGuardTransport({
      mode: 'SOCKS5H_PROXY',
      socks5h: {
        proxyHost: parsed.hostname,
        proxyPort: Number(parsed.port || 1080),
      },
    });
  }

  const mode: TransportMode = 'REAL_NYM_MIXNET';
  return new MixGuardTransport({ mode });
}

async function runDemo(flags: Map<string, string | boolean>) {
  const transport = resolveTransport(flags);
  console.log(`\n=== MixGuard BNB Agent — Live Privacy Demo (${transport.mode}) ===`);
  await transport.connect();
  const status = transport.getStatus();
  console.log(`Tunnel ready: ${status.tunnelState} (startup: ${status.startupLatencyMs} ms)`);

  const runner = createMixGuardBnbRunner(transport);

  const ip = await runner.sourceIpEcho(ECHO_IP_URL);
  console.log(`\n[Echo] Nym Mixnet Exit IP: ${ip.ip} (${ip.latencyMs} ms)`);

  const rpc = await runner.rpcQuery();
  console.log(`\n[Flow 1: bsc_rpc_query] Block #${rpc.blockNumber}, Gas=${rpc.gasPriceGwei} gwei, Token=${rpc.token.symbol} (${rpc.latencyMs} ms)`);

  const tx = await runner.privateTxBuilder();
  console.log(`\n[Flow 2: bsc_private_tx_builder] Ephemeral signer=${tx.signerAddress}, Nonce=${tx.nonce}, EstGas=${tx.estimatedGas}, EIP-155 Recovered=${tx.signatureValid} (${tx.latencyMs} ms)`);

  const eip712 = await runner.eip712IntentSign();
  console.log(`\n[EIP-712 Intent] Signer=${eip712.signerAddress}, Verified=${eip712.verified}`);

  const intel = await runner.contractIntel();
  console.log(`\n[Flow 3: agent_contract_intel] Verdict=${intel.decision.verdict}, Bytecode=${intel.bytecodeBytes}B, BNB=$${intel.bnbPriceUsd}, EstTxCost=$${intel.estimatedSimpleTransferUsd} (${intel.latencyMs} ms)`);

  const finalStatus = transport.getStatus();
  console.log(`\n[MixGuard Audit] Routed=${finalStatus.routedRequests}, Blocked=${finalStatus.blockedRequests}, DirectSocketBypasses=${finalStatus.directSocketBypasses}`);

  await transport.disconnect();
  // @nymproject/mix-tunnel WASM keeps internal timers alive in Node.js; exit cleanly as documented by Nym.
  process.exit(0);
}

async function runReport(flags: Map<string, string | boolean>) {
  const transport = resolveTransport(flags);
  const samples = Number(flags.get('samples') ?? 3);
  const allowDirectBaseline = Boolean(flags.get('allow-direct-baseline'));
  const redactClearnetIp = Boolean(flags.get('redact-clearnet-ip'));

  console.log(`\n=== MixGuard BNB Agent — Automated Routing Report (${transport.mode}) ===`);
  await transport.connect();
  console.log(`Tunnel state: ${transport.getStatus().tunnelState} (${transport.getStatus().startupLatencyMs} ms)`);

  const report = await generateRoutingReport({
    transport,
    samples,
    allowDirectBaseline,
    redactClearnetIp,
    onProgress: (m) => console.log(m),
  });

  const paths = await writeRoutingReportArtifacts(report, PROJECT_ROOT);
  console.log(`\nReport Verdict: ${report.summaryVerdict}`);
  console.log(`  JSON:     ${paths.jsonPath}`);
  console.log(`  Markdown: ${paths.mdPath}`);
  console.log(`  Web Data: ${paths.webDataPath}`);

  await transport.disconnect();
  process.exit(report.summaryVerdict === 'PASS' ? 0 : 1);
}

async function main() {
  const { command, flags } = parseArgs(process.argv.slice(2));
  if (command === 'demo') {
    await runDemo(flags);
    return;
  }
  if (command === 'report') {
    await runReport(flags);
    return;
  }

  console.log(`MixGuard BNB Agent CLI

Usage:
  node src/cli.ts demo [--socks5h 127.0.0.1:1080]
  node src/cli.ts report [--samples 3] [--allow-direct-baseline] [--redact-clearnet-ip] [--socks5h 127.0.0.1:1080]
  node src/mcp-server.ts
`);
}

main().catch((err) => {
  console.error('Fatal error:', err);
  process.exit(1);
});
