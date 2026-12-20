import assert from 'node:assert/strict';
import test from 'node:test';
import { createMcpHandler } from '../src/mcp-server.ts';
import { MixGuardTransport } from '../src/transport.ts';
import { createMockBscHandler } from './helpers.ts';

test('MCP JSON-RPC handler supports initialize, tools/list, all 5 BNB privacy tools, and unknown tool error', async () => {
  const transport = new MixGuardTransport({
    mode: 'MOCK_MIXNET_TEST',
    installGlobalGuards: false,
    mockHandler: createMockBscHandler(),
  });
  await transport.connect();

  const handle = createMcpHandler(transport);

  // 1. initialize
  const initRes = await handle({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(initRes?.id, 1);
  const initResult = initRes?.result as { serverInfo: { name: string } };
  assert.equal(initResult.serverInfo.name, 'mixguard-bnb-agent');

  // 2. notification returns null
  const notifRes = await handle({ jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.equal(notifRes, null);

  // 3. tools/list
  const listRes = await handle({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  const tools = (listRes?.result as { tools: Array<{ name: string }> }).tools;
  assert.equal(tools.length, 5);
  assert.deepEqual(
    tools.map((t) => t.name),
    [
      'bsc_rpc_query',
      'bsc_private_tx_builder',
      'bsc_eip712_sign_intent',
      'agent_contract_intel',
      'mixguard_audit_status',
    ],
  );

  // 4. Call each tool
  for (const [idx, toolName] of tools.map((t) => t.name).entries()) {
    const callRes = await handle({
      jsonrpc: '2.0',
      id: 10 + idx,
      method: 'tools/call',
      params: { name: toolName, arguments: {} },
    });
    const content = (callRes?.result as { content: Array<{ text: string }>; isError?: boolean });
    assert.ok(!content.isError, `Tool ${toolName} returned error: ${content.content?.[0]?.text}`);
    const parsed = JSON.parse(content.content[0].text);
    assert.ok(parsed && typeof parsed === 'object');
  }

  // 5. Unknown tool returns JSON-RPC error -32601
  const badRes = await handle({
    jsonrpc: '2.0',
    id: 99,
    method: 'tools/call',
    params: { name: 'nonexistent_tool', arguments: {} },
  });
  assert.equal(badRes?.error?.code, -32601);

  await transport.disconnect();
});
