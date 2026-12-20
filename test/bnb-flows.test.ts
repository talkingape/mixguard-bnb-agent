import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createMixGuardBnbRunner,
  runBscEip712IntentSign,
} from '../src/bnb-flows.ts';
import { MixGuardTransport } from '../src/transport.ts';
import { createMockBscHandler } from './helpers.ts';

test('All 4 BNB Chain flows + EIP-712 intent signing run cleanly through MixGuardTransport', async () => {
  const transport = new MixGuardTransport({
    mode: 'MOCK_MIXNET_TEST',
    installGlobalGuards: false,
    mockHandler: createMockBscHandler(),
  });
  await transport.connect();
  const runner = createMixGuardBnbRunner(transport);

  // Flow 1: RPC + BEP-20 query
  const rpc = await runner.rpcQuery();
  assert.equal(rpc.chainId, 97);
  assert.equal(rpc.blockNumber, String(0x8e90d00));
  assert.equal(rpc.gasPriceGwei, '1');
  assert.equal(rpc.bnbBalance, '1');
  assert.equal(rpc.token.symbol, 'WBNB');
  assert.equal(rpc.token.name, 'Wrapped BNB');
  assert.equal(rpc.token.decimals, 18);
  assert.equal(rpc.token.holderBalance, '5');

  // Flow 2: Offline EIP-155 tx builder & signature recovery
  const tx = await runner.privateTxBuilder({ valueBnb: '0.002' });
  assert.equal(tx.chainId, 97);
  assert.equal(tx.ephemeralAccount, true);
  assert.equal(tx.estimatedGas, '21000');
  assert.equal(tx.signatureValid, true);
  assert.equal(tx.recoveredSigner.toLowerCase(), tx.signerAddress.toLowerCase());
  assert.ok(tx.signedTxHex.startsWith('0x'));

  // EIP-712 structured AgentTransferIntent signing
  const eip712 = await runBscEip712IntentSign();
  assert.equal(eip712.chainId, 97);
  assert.equal(eip712.verified, true);
  assert.ok(eip712.signature.startsWith('0x'));

  // Flow 3: AI Agent contract intelligence + Flow 4 DeFiLlama oracle
  const intel = await runner.contractIntel({ includeOffchainPrice: true });
  assert.equal(intel.isContract, true);
  assert.equal(intel.bytecodeBytes, 480);
  assert.equal(intel.tokenSymbol, 'WBNB');
  assert.equal(intel.bnbPriceUsd, 642.5);
  assert.equal(intel.decision.verdict, 'SAFE_STANDARD_BEP20');
  assert.equal(intel.decision.recommendedGasTier, 'standard');

  assert.equal(transport.getStatus().directSocketBypasses, 0);
  await transport.disconnect();
});
