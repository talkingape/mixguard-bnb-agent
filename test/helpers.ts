import { encodeAbiParameters, parseAbiParameters } from 'viem';
import type { MockHandler } from '../src/transport.ts';

function encodeStringResult(val: string): `0x${string}` {
  return encodeAbiParameters(parseAbiParameters('string'), [val]);
}

function encodeUintResult(val: bigint): `0x${string}` {
  return encodeAbiParameters(parseAbiParameters('uint256'), [val]);
}

export function createMockBscHandler(): MockHandler {
  return async (url: URL, init?: RequestInit) => {
    if (url.hostname === 'api.ipify.org') {
      return new Response(JSON.stringify({ ip: '198.51.100.42' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }

    if (url.hostname === 'coins.llama.fi') {
      return new Response(
        JSON.stringify({
          coins: {
            'coingecko:binancecoin': {
              price: 642.5,
              symbol: 'BNB',
              confidence: 0.99,
              timestamp: 1797720000,
            },
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }

    const rawBody = typeof init?.body === 'string' ? init.body : '';
    const parsed = JSON.parse(rawBody);
    const handleSingle = (req: { id: number; method: string; params?: unknown[] }) => {
      switch (req.method) {
        case 'eth_chainId':
          return { jsonrpc: '2.0', id: req.id, result: '0x61' };
        case 'eth_blockNumber':
          return { jsonrpc: '2.0', id: req.id, result: '0x8e90d00' };
        case 'eth_gasPrice':
          return { jsonrpc: '2.0', id: req.id, result: '0x3b9aca00' };
        case 'eth_getBalance':
          return { jsonrpc: '2.0', id: req.id, result: '0xde0b6b3a7640000' };
        case 'eth_getTransactionCount':
          return { jsonrpc: '2.0', id: req.id, result: '0x0' };
        case 'eth_estimateGas':
          return { jsonrpc: '2.0', id: req.id, result: '0x5208' };
        case 'eth_getCode':
          return { jsonrpc: '2.0', id: req.id, result: `0x${'60806040'.repeat(120)}` };
        case 'eth_call': {
          const callObj = (req.params?.[0] ?? {}) as { data?: string };
          const selector = (callObj.data ?? '').slice(0, 10);
          if (selector === '0x06fdde03') return { jsonrpc: '2.0', id: req.id, result: encodeStringResult('Wrapped BNB') };
          if (selector === '0x95d89b41') return { jsonrpc: '2.0', id: req.id, result: encodeStringResult('WBNB') };
          if (selector === '0x313ce567') return { jsonrpc: '2.0', id: req.id, result: encodeUintResult(18n) };
          if (selector === '0x18160ddd') return { jsonrpc: '2.0', id: req.id, result: encodeUintResult(1000000000000000000000n) };
          if (selector === '0x70a08231') return { jsonrpc: '2.0', id: req.id, result: encodeUintResult(5000000000000000000n) };
          return { jsonrpc: '2.0', id: req.id, result: '0x' };
        }
        default:
          return { jsonrpc: '2.0', id: req.id, error: { code: -32601, message: `Unsupported ${req.method}` } };
      }
    };

    const payload = Array.isArray(parsed) ? parsed.map(handleSingle) : handleSingle(parsed);
    return new Response(JSON.stringify(payload), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
}
