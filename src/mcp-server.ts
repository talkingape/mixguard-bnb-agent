import readline from 'node:readline';
import { pathToFileURL } from 'node:url';
import type { Address, Hex } from 'viem';
import { createMixGuardBnbRunner } from './bnb-flows.ts';
import { CLEARNET_EXCEPTIONS, NETWORK_FLOWS } from './config.ts';
import { MixGuardTransport, type TransportMode } from './transport.ts';

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export const MCP_TOOLS = [
  {
    name: 'bsc_rpc_query',
    description:
      'Query BSC Testnet block height, gas price, BNB balance, and BEP-20 token metadata strictly over Nym Mixnet.',
    inputSchema: {
      type: 'object',
      properties: {
        address: { type: 'string', description: 'Optional 0x BSC address to inspect' },
        tokenAddress: { type: 'string', description: 'Optional 0x BEP-20 token address (defaults to Testnet WBNB)' },
      },
    },
  },
  {
    name: 'bsc_private_tx_builder',
    description:
      'Construct and offline-sign an EIP-155 BSC Testnet transaction while fetching nonce and gas estimates over Nym Mixnet (dry-run, zero funds risked).',
    inputSchema: {
      type: 'object',
      properties: {
        recipient: { type: 'string', description: 'Optional 0x recipient address' },
        valueBnb: { type: 'string', description: 'Optional BNB amount string (default 0.0001)' },
      },
    },
  },
  {
    name: 'bsc_eip712_sign_intent',
    description:
      'Sign and locally verify a BNB Chain EIP-712 structured AgentTransferIntent offline.',
    inputSchema: {
      type: 'object',
      properties: {
        recipient: { type: 'string', description: 'Optional 0x recipient address' },
        token: { type: 'string', description: 'Optional 0x BEP-20 token address' },
      },
    },
  },
  {
    name: 'agent_contract_intel',
    description:
      'Inspect a BSC contract (bytecode size, BEP-20 metadata, live gas price, off-chain DeFiLlama BNB/USD quote) over Nym Mixnet and return an execution policy verdict.',
    inputSchema: {
      type: 'object',
      properties: {
        contractAddress: { type: 'string', description: 'Optional 0x contract address (defaults to Testnet WBNB)' },
        includeOffchainPrice: { type: 'boolean', description: 'Whether to fetch BNB/USD price via DeFiLlama over mixnet' },
      },
    },
  },
  {
    name: 'mixguard_audit_status',
    description:
      'Return MixGuard fail-closed transport status, covered network flows, clearnet exceptions, socket bypass count, and recent guard audit log.',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
] as const;

export function createMcpHandler(transport: MixGuardTransport) {
  const runner = createMixGuardBnbRunner(transport);

  return async function handleMcpRequest(req: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    if (req.method === 'notifications/initialized' || req.id === undefined) {
      return null;
    }

    const id = req.id ?? null;

    try {
      if (req.method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: '2024-11-05',
            capabilities: { tools: {} },
            serverInfo: {
              name: 'mixguard-bnb-agent',
              version: '0.1.0',
            },
          },
        };
      }

      if (req.method === 'tools/list') {
        return {
          jsonrpc: '2.0',
          id,
          result: { tools: MCP_TOOLS },
        };
      }

      if (req.method === 'tools/call') {
        const name = typeof req.params?.name === 'string' ? req.params.name : '';
        const args = (req.params?.arguments ?? {}) as Record<string, unknown>;
        let payload: unknown;

        switch (name) {
          case 'bsc_rpc_query':
            payload = await runner.rpcQuery({
              address: typeof args.address === 'string' ? (args.address as Address) : undefined,
              tokenAddress: typeof args.tokenAddress === 'string' ? (args.tokenAddress as Address) : undefined,
            });
            break;

          case 'bsc_private_tx_builder':
            payload = await runner.privateTxBuilder({
              recipient: typeof args.recipient === 'string' ? (args.recipient as Address) : undefined,
              valueBnb: typeof args.valueBnb === 'string' ? args.valueBnb : undefined,
              privateKey: typeof args.privateKey === 'string' ? (args.privateKey as Hex) : undefined,
            });
            break;

          case 'bsc_eip712_sign_intent':
            payload = await runner.eip712IntentSign({
              recipient: typeof args.recipient === 'string' ? (args.recipient as Address) : undefined,
              token: typeof args.token === 'string' ? (args.token as Address) : undefined,
            });
            break;

          case 'agent_contract_intel':
            payload = await runner.contractIntel({
              contractAddress:
                typeof args.contractAddress === 'string' ? (args.contractAddress as Address) : undefined,
              includeOffchainPrice:
                typeof args.includeOffchainPrice === 'boolean' ? args.includeOffchainPrice : true,
            });
            break;

          case 'mixguard_audit_status':
            payload = {
              status: transport.getStatus(),
              coveredFlows: NETWORK_FLOWS,
              clearnetExceptions: CLEARNET_EXCEPTIONS,
              recentAuditEvents: transport.guard.getAuditLog().slice(-25),
              socketBypasses: transport.guard.getSocketBypasses(),
            };
            break;

          default:
            return {
              jsonrpc: '2.0',
              id,
              error: { code: -32601, message: `Unknown tool: ${name}` },
            };
        }

        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          },
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${req.method}` },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: err instanceof Error ? err.message : String(err) }],
        },
      };
    }
  };
}

export async function startStdioMcpServer(opts?: { mode?: TransportMode }): Promise<void> {
  const mode: TransportMode = opts?.mode ?? 'REAL_NYM_MIXNET';
  const transport = new MixGuardTransport({ mode });

  // Log diagnostics exclusively to stderr so stdout stays strictly JSON-RPC 2.0
  process.stderr.write(`[mixguard-mcp] Booting transport mode=${mode}...\n`);
  await transport.connect();
  process.stderr.write(`[mixguard-mcp] Ready (${transport.getStatus().tunnelState}). Listening on stdio.\n`);

  const handle = createMcpHandler(transport);
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const res = await handle(req);
      if (res) {
        process.stdout.write(`${JSON.stringify(res)}\n`);
      }
    } catch (err) {
      const errRes: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: `Parse error: ${err instanceof Error ? err.message : String(err)}` },
      };
      process.stdout.write(`${JSON.stringify(errRes)}\n`);
    }
  });

  rl.on('close', async () => {
    await transport.disconnect();
    process.exit(0);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startStdioMcpServer().catch((err) => {
    process.stderr.write(`[mixguard-mcp] Fatal startup error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });
}
