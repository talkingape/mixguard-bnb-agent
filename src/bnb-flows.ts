import {
  createPublicClient,
  formatEther,
  formatGwei,
  formatUnits,
  http,
  parseAbi,
  parseEther,
  recoverTransactionAddress,
  verifyTypedData,
  type Address,
  type Hex,
  type TransactionSerializedLegacy,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { bscTestnet } from 'viem/chains';
import {
  BSC_TESTNET_RPC,
  BSC_TESTNET_SAMPLE_ADDRESS,
  BSC_TESTNET_WBNB,
  DEFILLAMA_BNB_PRICE_URL,
} from './config.ts';
import type { MixGuardTransport } from './transport.ts';

const BEP20_ABI = parseAbi([
  'function name() view returns (string)',
  'function symbol() view returns (string)',
  'function decimals() view returns (uint8)',
  'function totalSupply() view returns (uint256)',
  'function balanceOf(address owner) view returns (uint256)',
  'function transfer(address to, uint256 amount) returns (bool)',
]);

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export function createBscTestnetClient(fetchFn: FetchLike, rpcUrl = BSC_TESTNET_RPC) {
  return createPublicClient({
    chain: bscTestnet,
    transport: http(rpcUrl, {
      fetchFn: fetchFn as typeof fetch,
      batch: { wait: 25, batchSize: 16 },
      timeout: 60_000,
      retryCount: 1,
      retryDelay: 800,
    }),
  });
}

export interface BscRpcQueryResult {
  flow: 'bsc_rpc_query';
  rpcUrl: string;
  chainId: number;
  blockNumber: string;
  gasPriceGwei: string;
  address: Address;
  bnbBalance: string;
  token: {
    address: Address;
    name: string;
    symbol: string;
    decimals: number;
    totalSupply: string;
    holderBalance: string;
  };
  latencyMs: number;
}

/**
 * Flow 1: Privacy-routed BSC Testnet RPC & BEP-20 query.
 * Batches independent RPC reads concurrently (per Nym's integration advice:
 * bound concurrency, avoid unnecessary sequential mixnet round trips).
 */
export async function runBscRpcQuery(
  fetchFn: FetchLike,
  opts?: {
    rpcUrl?: string;
    address?: Address;
    tokenAddress?: Address;
  },
): Promise<BscRpcQueryResult> {
  const rpcUrl = opts?.rpcUrl ?? BSC_TESTNET_RPC;
  const address = opts?.address ?? BSC_TESTNET_SAMPLE_ADDRESS;
  const tokenAddress = opts?.tokenAddress ?? BSC_TESTNET_WBNB;
  const client = createBscTestnetClient(fetchFn, rpcUrl);

  const t0 = performance.now();
  const [blockNumber, gasPrice, balance, name, symbol, decimals, totalSupply, holderBalance] =
    await Promise.all([
      client.getBlockNumber(),
      client.getGasPrice(),
      client.getBalance({ address }),
      client.readContract({ address: tokenAddress, abi: BEP20_ABI, functionName: 'name' }),
      client.readContract({ address: tokenAddress, abi: BEP20_ABI, functionName: 'symbol' }),
      client.readContract({ address: tokenAddress, abi: BEP20_ABI, functionName: 'decimals' }),
      client.readContract({ address: tokenAddress, abi: BEP20_ABI, functionName: 'totalSupply' }),
      client.readContract({
        address: tokenAddress,
        abi: BEP20_ABI,
        functionName: 'balanceOf',
        args: [address],
      }),
    ]);

  return {
    flow: 'bsc_rpc_query',
    rpcUrl,
    chainId: bscTestnet.id,
    blockNumber: blockNumber.toString(),
    gasPriceGwei: formatGwei(gasPrice),
    address,
    bnbBalance: formatEther(balance),
    token: {
      address: tokenAddress,
      name,
      symbol,
      decimals,
      totalSupply: formatUnits(totalSupply, decimals),
      holderBalance: formatUnits(holderBalance, decimals),
    },
    latencyMs: Math.round(performance.now() - t0),
  };
}

export interface PrivateTxBuilderResult {
  flow: 'bsc_private_tx_builder';
  chainId: number;
  rpcUrl: string;
  signerAddress: Address;
  ephemeralAccount: boolean;
  recipient: Address;
  valueBnb: string;
  nonce: number;
  gasPriceGwei: string;
  estimatedGas: string;
  signedTxHex: Hex;
  recoveredSigner: Address;
  signatureValid: boolean;
  broadcastMode: 'dry-run';
  latencyMs: number;
}

/**
 * Flow 2: Offline EIP-155 transaction construction & signing + mixnet-routed nonce/gas lookup.
 * Generates an ephemeral BSC Testnet account by default so zero real funds are ever at risk,
 * isolates the signing host IP from the RPC node, and verifies EIP-155 signature recovery locally.
 */
export async function runBscPrivateTxBuilder(
  fetchFn: FetchLike,
  opts?: {
    rpcUrl?: string;
    privateKey?: Hex;
    recipient?: Address;
    valueBnb?: string;
  },
): Promise<PrivateTxBuilderResult> {
  const rpcUrl = opts?.rpcUrl ?? BSC_TESTNET_RPC;
  const ephemeralAccount = !opts?.privateKey;
  const privateKey = opts?.privateKey ?? generatePrivateKey();
  const account = privateKeyToAccount(privateKey);
  const recipient = opts?.recipient ?? BSC_TESTNET_SAMPLE_ADDRESS;
  const valueBnb = opts?.valueBnb ?? '0.0001';
  const client = createBscTestnetClient(fetchFn, rpcUrl);

  const t0 = performance.now();

  // Fetch nonce, gas price, and transfer gas estimate concurrently over mixnet
  const [nonce, gasPrice, estimatedGas] = await Promise.all([
    client.getTransactionCount({ address: account.address }),
    client.getGasPrice(),
    client.estimateGas({
      account: account.address,
      to: recipient,
      value: 0n,
      data: '0x',
    }),
  ]);

  // Construct & sign legacy EIP-155 transaction completely offline
  const signedTxHex = await account.signTransaction({
    chainId: bscTestnet.id,
    nonce,
    gasPrice,
    gas: estimatedGas,
    to: recipient,
    value: parseEther(valueBnb),
    data: '0x',
    type: 'legacy',
  });

  const recoveredSigner = await recoverTransactionAddress({
    serializedTransaction: signedTxHex as TransactionSerializedLegacy,
  });
  const signatureValid = recoveredSigner.toLowerCase() === account.address.toLowerCase();

  return {
    flow: 'bsc_private_tx_builder',
    chainId: bscTestnet.id,
    rpcUrl,
    signerAddress: account.address,
    ephemeralAccount,
    recipient,
    valueBnb,
    nonce,
    gasPriceGwei: formatGwei(gasPrice),
    estimatedGas: estimatedGas.toString(),
    signedTxHex,
    recoveredSigner,
    signatureValid,
    broadcastMode: 'dry-run',
    latencyMs: Math.round(performance.now() - t0),
  };
}

export interface Eip712IntentResult {
  flow: 'bsc_eip712_sign_intent';
  chainId: number;
  signerAddress: Address;
  domain: {
    name: string;
    version: string;
    chainId: number;
    verifyingContract: Address;
  };
  message: {
    agent: Address;
    token: Address;
    recipient: Address;
    maxAmountWei: string;
    nonce: string;
    deadline: string;
  };
  signature: Hex;
  verified: boolean;
}

/**
 * Offline EIP-712 structured typed-data signing & verification for BNB Chain Agent Intents.
 */
export async function runBscEip712IntentSign(opts?: {
  privateKey?: Hex;
  token?: Address;
  recipient?: Address;
  maxAmountWei?: bigint;
  nonce?: bigint;
}): Promise<Eip712IntentResult> {
  const account = privateKeyToAccount(opts?.privateKey ?? generatePrivateKey());
  const token = opts?.token ?? BSC_TESTNET_WBNB;
  const recipient = opts?.recipient ?? BSC_TESTNET_SAMPLE_ADDRESS;
  const maxAmountWei = opts?.maxAmountWei ?? parseEther('0.05');
  const nonce = opts?.nonce ?? 1n;
  const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);

  const domain = {
    name: 'MixGuardBNBAgentIntent',
    version: '1',
    chainId: bscTestnet.id,
    verifyingContract: BSC_TESTNET_WBNB,
  } as const;

  const types = {
    AgentTransferIntent: [
      { name: 'agent', type: 'address' },
      { name: 'token', type: 'address' },
      { name: 'recipient', type: 'address' },
      { name: 'maxAmountWei', type: 'uint256' },
      { name: 'nonce', type: 'uint256' },
      { name: 'deadline', type: 'uint256' },
    ],
  } as const;

  const message = {
    agent: account.address,
    token,
    recipient,
    maxAmountWei,
    nonce,
    deadline,
  };

  const signature = await account.signTypedData({
    domain,
    types,
    primaryType: 'AgentTransferIntent',
    message,
  });

  const verified = await verifyTypedData({
    address: account.address,
    domain,
    types,
    primaryType: 'AgentTransferIntent',
    message,
    signature,
  });

  return {
    flow: 'bsc_eip712_sign_intent',
    chainId: bscTestnet.id,
    signerAddress: account.address,
    domain: { ...domain },
    message: {
      agent: message.agent,
      token: message.token,
      recipient: message.recipient,
      maxAmountWei: message.maxAmountWei.toString(),
      nonce: message.nonce.toString(),
      deadline: message.deadline.toString(),
    },
    signature,
    verified,
  };
}

export interface DefiOraclePriceResult {
  flow: 'bnb_defi_oracle_price';
  endpoint: string;
  symbol: string;
  priceUsd: number;
  confidence: number | null;
  timestamp: number;
  latencyMs: number;
}

/**
 * Flow 4: Off-chain BNB/USD oracle price lookup via DeFiLlama routed over Nym Mixnet.
 */
export async function runDefiOraclePrice(
  fetchFn: FetchLike,
  endpoint = DEFILLAMA_BNB_PRICE_URL,
): Promise<DefiOraclePriceResult> {
  const t0 = performance.now();
  const res = await fetchFn(endpoint, {
    method: 'GET',
    headers: { accept: 'application/json' },
  });
  if (!res.ok) {
    throw new Error(`DeFiLlama oracle returned HTTP ${res.status}`);
  }
  const data = (await res.json()) as {
    coins?: Record<string, { price?: number; symbol?: string; confidence?: number; timestamp?: number }>;
  };
  const bnb = data.coins?.['coingecko:binancecoin'];
  if (!bnb || typeof bnb.price !== 'number') {
    throw new Error('Unexpected DeFiLlama response schema for coingecko:binancecoin');
  }

  return {
    flow: 'bnb_defi_oracle_price',
    endpoint,
    symbol: bnb.symbol ?? 'BNB',
    priceUsd: bnb.price,
    confidence: bnb.confidence ?? null,
    timestamp: bnb.timestamp ?? Math.floor(Date.now() / 1000),
    latencyMs: Math.round(performance.now() - t0),
  };
}

export interface AgentContractIntelResult {
  flow: 'agent_contract_intel';
  chainId: number;
  contractAddress: Address;
  isContract: boolean;
  bytecodeBytes: number;
  tokenSymbol: string | null;
  tokenName: string | null;
  gasPriceGwei: string;
  bnbPriceUsd: number | null;
  estimatedSimpleTransferUsd: string | null;
  decision: {
    verdict: 'SAFE_STANDARD_BEP20' | 'CONTRACT_NON_BEP20' | 'EOA_NO_BYTECODE';
    recommendedGasTier: 'standard' | 'elevated';
    rationale: string;
  };
  latencyMs: number;
}

/**
 * Flow 3: AI Agent contract bytecode, BEP-20 metadata, gas oracle, and USD cost policy engine.
 * Combines on-chain BSC RPC calls + off-chain DeFiLlama price lookup inside the same mixnet tunnel
 * so neither the RPC node nor the market data provider can link the agent's research to its IP.
 */
export async function runAgentContractIntel(
  fetchFn: FetchLike,
  opts?: {
    rpcUrl?: string;
    contractAddress?: Address;
    includeOffchainPrice?: boolean;
  },
): Promise<AgentContractIntelResult> {
  const rpcUrl = opts?.rpcUrl ?? BSC_TESTNET_RPC;
  const contractAddress = opts?.contractAddress ?? BSC_TESTNET_WBNB;
  const includeOffchainPrice = opts?.includeOffchainPrice ?? true;
  const client = createBscTestnetClient(fetchFn, rpcUrl);

  const t0 = performance.now();

  const [code, gasPrice, priceResult] = await Promise.all([
    client.getCode({ address: contractAddress }),
    client.getGasPrice(),
    includeOffchainPrice
      ? runDefiOraclePrice(fetchFn).catch(() => null)
      : Promise.resolve(null),
  ]);

  const bytecodeBytes = code && code !== '0x' ? (code.length - 2) / 2 : 0;
  const isContract = bytecodeBytes > 0;

  let tokenName: string | null = null;
  let tokenSymbol: string | null = null;
  if (isContract) {
    const [n, s] = await Promise.all([
      client
        .readContract({ address: contractAddress, abi: BEP20_ABI, functionName: 'name' })
        .catch(() => null),
      client
        .readContract({ address: contractAddress, abi: BEP20_ABI, functionName: 'symbol' })
        .catch(() => null),
    ]);
    tokenName = n;
    tokenSymbol = s;
  }

  const gasPriceGweiNum = Number(formatGwei(gasPrice));
  const recommendedGasTier = gasPriceGweiNum > 10 ? 'elevated' : 'standard';
  const transferCostBnb = Number(formatEther(gasPrice * 21_000n));
  const bnbPriceUsd = priceResult?.priceUsd ?? null;
  const estimatedSimpleTransferUsd =
    bnbPriceUsd !== null ? (transferCostBnb * bnbPriceUsd).toFixed(6) : null;

  let verdict: AgentContractIntelResult['decision']['verdict'];
  let rationale: string;
  if (!isContract) {
    verdict = 'EOA_NO_BYTECODE';
    rationale = 'Target has no deployed EVM bytecode; treat as EOA rather than BEP-20 contract.';
  } else if (tokenSymbol && tokenName) {
    verdict = 'SAFE_STANDARD_BEP20';
    rationale = `Verified live BSC contract (${bytecodeBytes} bytes) implementing BEP-20 metadata (${tokenName} / ${tokenSymbol}); gas at ${gasPriceGweiNum.toFixed(3)} gwei.`;
  } else {
    verdict = 'CONTRACT_NON_BEP20';
    rationale = `Contract deployed (${bytecodeBytes} bytes) but does not expose standard BEP-20 name/symbol view methods.`;
  }

  return {
    flow: 'agent_contract_intel',
    chainId: bscTestnet.id,
    contractAddress,
    isContract,
    bytecodeBytes,
    tokenSymbol,
    tokenName,
    gasPriceGwei: formatGwei(gasPrice),
    bnbPriceUsd,
    estimatedSimpleTransferUsd,
    decision: {
      verdict,
      recommendedGasTier,
      rationale,
    },
    latencyMs: Math.round(performance.now() - t0),
  };
}

export async function runSourceIpEcho(
  fetchFn: FetchLike,
  echoUrl: string,
): Promise<{ ip: string; latencyMs: number }> {
  const t0 = performance.now();
  const res = await fetchFn(echoUrl, {
    method: 'GET',
    headers: { accept: 'application/json' },
  });
  if (!res.ok) {
    throw new Error(`Echo IP service returned HTTP ${res.status}`);
  }
  const body = (await res.json()) as { ip?: string };
  if (!body.ip) {
    throw new Error('Echo IP service response missing "ip" field');
  }
  return { ip: body.ip, latencyMs: Math.round(performance.now() - t0) };
}

export function createMixGuardBnbRunner(transport: MixGuardTransport) {
  return {
    rpcQuery: (opts?: Parameters<typeof runBscRpcQuery>[1]) => runBscRpcQuery(transport.fetch, opts),
    privateTxBuilder: (opts?: Parameters<typeof runBscPrivateTxBuilder>[1]) =>
      runBscPrivateTxBuilder(transport.fetch, opts),
    eip712IntentSign: (opts?: Parameters<typeof runBscEip712IntentSign>[0]) =>
      runBscEip712IntentSign(opts),
    contractIntel: (opts?: Parameters<typeof runAgentContractIntel>[1]) =>
      runAgentContractIntel(transport.fetch, opts),
    defiOraclePrice: (endpoint?: string) => runDefiOraclePrice(transport.fetch, endpoint),
    sourceIpEcho: (echoUrl: string) => runSourceIpEcho(transport.fetch, echoUrl),
  };
}
