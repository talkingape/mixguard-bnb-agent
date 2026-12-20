export interface ClearnetException {
  id: string;
  endpoint: string;
  direction: 'outbound-encrypted-outer' | 'loopback-local' | 'opt-in-benchmark-only';
  classification: 'clearnet-exception';
  reason: string;
  dataExposed: string;
  mitigation: string;
}

export interface NetworkFlowDefinition {
  id: string;
  name: string;
  category: 'onchain-rpc' | 'tx-simulation' | 'agent-intel' | 'offchain-oracle' | 'ip-verification';
  defaultEndpoint: string;
  route: 'nym-mixnet';
  bnbStackUsed: string[];
  privacyBenefit: string;
}

export const BSC_TESTNET_RPC = 'https://bsc-testnet-rpc.publicnode.com';
export const BSC_TESTNET_RPC_FALLBACK = 'https://data-seed-prebsc-1-s1.bnbchain.org:8545';
export const BSC_MAINNET_RPC = 'https://bsc-dataseed.bnbchain.org';

// Official Wrapped BNB (WBNB) contract on BSC Testnet (chainId 97)
export const BSC_TESTNET_WBNB = '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd' as const;
// Standard burn/zero-activity inspection address on BSC Testnet
export const BSC_TESTNET_SAMPLE_ADDRESS = '0x000000000000000000000000000000000000dEaD' as const;

export const ECHO_IP_URL = 'https://api.ipify.org?format=json';
export const DEFILLAMA_BNB_PRICE_URL = 'https://coins.llama.fi/prices/current/coingecko:binancecoin';

export const DEFAULT_ALLOWED_HOSTS: readonly string[] = [
  'bsc-testnet-rpc.publicnode.com',
  'data-seed-prebsc-1-s1.bnbchain.org',
  'data-seed-prebsc-2-s1.bnbchain.org',
  'bsc-dataseed.bnbchain.org',
  'api.ipify.org',
  'coins.llama.fi',
];

export const NETWORK_FLOWS: readonly NetworkFlowDefinition[] = [
  {
    id: 'bsc_rpc_query',
    name: 'BSC Testnet RPC & BEP-20 Read Query',
    category: 'onchain-rpc',
    defaultEndpoint: BSC_TESTNET_RPC,
    route: 'nym-mixnet',
    bnbStackUsed: ['viem/chains (bscTestnet)', 'BSC JSON-RPC (eth_blockNumber, eth_gasPrice, eth_getBalance, eth_call)', 'BEP-20 ABI'],
    privacyBenefit: 'Prevents RPC providers from linking queried BNB addresses and token balances to the user or agent IP.',
  },
  {
    id: 'bsc_private_tx_builder',
    name: 'Offline EIP-155 / EIP-712 Signing & Private Tx Simulation',
    category: 'tx-simulation',
    defaultEndpoint: BSC_TESTNET_RPC,
    route: 'nym-mixnet',
    bnbStackUsed: ['EIP-155 (chainId 97)', 'EIP-712 Typed Data', 'eth_getTransactionCount', 'eth_estimateGas', 'viem local signer'],
    privacyBenefit: 'Isolates nonce lookup, gas estimation, and raw transaction broadcast metadata from the signing machine IP.',
  },
  {
    id: 'agent_contract_intel',
    name: 'AI Agent Contract Bytecode & Gas Intelligence',
    category: 'agent-intel',
    defaultEndpoint: BSC_TESTNET_RPC,
    route: 'nym-mixnet',
    bnbStackUsed: ['eth_getCode', 'eth_gasPrice', 'BEP-20 introspection', 'MCP stdio Agent Tool'],
    privacyBenefit: 'Hides which smart contracts and trading strategies an autonomous BNB Chain agent is inspecting.',
  },
  {
    id: 'bnb_defi_oracle_price',
    name: 'Off-Chain BNB/USD Oracle Quote (DeFiLlama)',
    category: 'offchain-oracle',
    defaultEndpoint: DEFILLAMA_BNB_PRICE_URL,
    route: 'nym-mixnet',
    bnbStackUsed: ['BNB native gas-to-USD valuation for BSC transaction policy'],
    privacyBenefit: 'Stops off-chain market data APIs from correlating price-check timestamps with subsequent on-chain BSC transactions.',
  },
  {
    id: 'source_ip_echo',
    name: 'Source-IP Egress Verification Probe',
    category: 'ip-verification',
    defaultEndpoint: ECHO_IP_URL,
    route: 'nym-mixnet',
    bnbStackUsed: ['Positive routing proof per Nym integration guide'],
    privacyBenefit: 'Proves outbound requests exit via a Nym IPR gateway rather than the host clearnet IP.',
  },
];

export const CLEARNET_EXCEPTIONS: readonly ClearnetException[] = [
  {
    id: 'nym-directory-and-entry-gateway',
    endpoint: 'https://validator.nymtech.net/* & wss://<nym-entry-gateway>:9001',
    direction: 'outbound-encrypted-outer',
    classification: 'clearnet-exception',
    reason: 'Required bootstrap directory lookup and outer WebSocket tunnel to the Nym entry gateway.',
    dataExposed: 'Observer sees connection to Nym network and Sphinx packet timing/volume; cannot see destination host, RPC method, or wallet address.',
    mitigation: 'forceTls: true, 3-hop Sphinx onion encryption, Poisson pacing, and Nym cover traffic remain enabled by default.',
  },
  {
    id: 'local-loopback-ipc',
    endpoint: 'stdio / 127.0.0.1 (optional local nym-socks5-client)',
    direction: 'loopback-local',
    classification: 'clearnet-exception',
    reason: 'Local MCP stdio communication or optional local nym-socks5-client daemon socket.',
    dataExposed: 'None on external networks; never leaves host loopback interface.',
    mitigation: 'Bound strictly to 127.0.0.1 or process stdio; remote IP literals are blocked by MixGuard.',
  },
  {
    id: 'benchmark-direct-baseline',
    endpoint: 'Selected benchmark URLs ONLY when --allow-direct-baseline is explicitly passed',
    direction: 'opt-in-benchmark-only',
    classification: 'clearnet-exception',
    reason: 'Required by the hackathon routing report to compare Direct Clearnet vs Nym Mixnet source IP and latency.',
    dataExposed: 'Host clearnet IP during the benchmark baseline phase only.',
    mitigation: 'Disabled by default in all normal agent/MCP operations; explicitly suspended only during the labeled baseline probe.',
  },
];
