import {
  disconnectMixTunnel,
  getTunnelState,
  mixFetch,
  setupMixTunnel,
  type SetupMixTunnelOpts,
} from '@nymproject/mix-fetch';
import { BypassGuard, MixGuardBypassError } from './bypass-guard.ts';
import { DEFAULT_ALLOWED_HOSTS } from './config.ts';
import { fetchViaSocks5h, type Socks5hProxyConfig } from './socks5h.ts';

export type TransportMode = 'REAL_NYM_MIXNET' | 'SOCKS5H_PROXY' | 'MOCK_MIXNET_TEST';

export type MockHandler = (url: URL, init?: RequestInit) => Promise<Response> | Response;

export interface MixGuardTransportOptions {
  mode: TransportMode;
  allowedHosts?: readonly string[];
  allowPlaintextHttp?: boolean;
  timeoutMs?: number;
  nymOpts?: SetupMixTunnelOpts;
  socks5h?: Socks5hProxyConfig;
  mockHandler?: MockHandler;
  installGlobalGuards?: boolean;
}

export interface TransportStatus {
  mode: TransportMode;
  ready: boolean;
  tunnelState: string;
  startupLatencyMs: number | null;
  routedRequests: number;
  blockedRequests: number;
  directSocketBypasses: number;
  allowedHosts: string[];
  coverTrafficEnabled: boolean;
  poissonTrafficEnabled: boolean;
  forceTls: boolean;
}

/**
 * Fail-closed Nym Mixnet transport wrapper.
 * - Primary backend: @nymproject/mix-fetch (in-process smolmix WASM, 3-hop Sphinx mixnet, IPR exit).
 * - Secondary backend: SOCKS5h (ATYP=0x03 remote DNS) for nym-socks5-client daemons.
 * - Never falls back to clearnet or environment proxy overrides when the tunnel is down.
 */
export class MixGuardTransport {
  readonly mode: TransportMode;
  readonly guard: BypassGuard;
  readonly timeoutMs: number;

  private readonly nymOpts: SetupMixTunnelOpts;
  private readonly socks5h?: Socks5hProxyConfig;
  private readonly mockHandler?: MockHandler;
  private readonly installGlobalGuards: boolean;

  private ready = false;
  private tunnelState = 'uninitialized';
  private startupLatencyMs: number | null = null;
  private routedRequests = 0;

  constructor(options: MixGuardTransportOptions) {
    this.mode = options.mode;
    this.timeoutMs = options.timeoutMs ?? 60_000;
    this.nymOpts = {
      forceTls: true,
      disableCoverTraffic: false,
      disablePoissonTraffic: false,
      connectTimeoutMs: 45_000,
      dnsTimeoutMs: 20_000,
      ...options.nymOpts,
    };
    this.socks5h = options.socks5h;
    this.mockHandler = options.mockHandler;
    this.installGlobalGuards = options.installGlobalGuards ?? true;
    this.guard = new BypassGuard({
      allowedHosts: options.allowedHosts ?? DEFAULT_ALLOWED_HOSTS,
      allowPlaintextHttp: options.allowPlaintextHttp ?? false,
      failClosed: true,
    });
  }

  async connect(): Promise<void> {
    if (this.ready) return;
    const t0 = performance.now();

    if (this.installGlobalGuards) {
      this.guard.installSocketMonitor();
      this.guard.installGlobalFetchGuard();
    }

    if (this.mode === 'REAL_NYM_MIXNET') {
      this.tunnelState = 'connecting';
      await setupMixTunnel(this.nymOpts);
      const state = await getTunnelState();
      this.tunnelState = state.state;
      if (state.state !== 'ready') {
        this.ready = false;
        throw new MixGuardBypassError(
          'TUNNEL_NOT_READY',
          'nym://mix-tunnel',
          `Nym mixnet tunnel failed to reach ready state (state=${state.state})`,
        );
      }
      this.ready = true;
    } else if (this.mode === 'SOCKS5H_PROXY') {
      if (!this.socks5h) {
        throw new Error('SOCKS5H_PROXY mode requires socks5h { proxyHost, proxyPort }');
      }
      this.tunnelState = `socks5h://${this.socks5h.proxyHost}:${this.socks5h.proxyPort}`;
      this.ready = true;
    } else {
      if (!this.mockHandler) {
        throw new Error('MOCK_MIXNET_TEST mode requires mockHandler');
      }
      this.tunnelState = 'mock-ready';
      this.ready = true;
    }

    this.startupLatencyMs = Math.round(performance.now() - t0);
  }

  async disconnect(): Promise<void> {
    this.ready = false;
    this.tunnelState = 'shutdown';
    if (this.mode === 'REAL_NYM_MIXNET') {
      try {
        await disconnectMixTunnel();
      } catch {
        // Ignore double-disconnect
      }
    }
    if (this.installGlobalGuards) {
      this.guard.uninstallGlobalFetchGuard();
      this.guard.uninstallSocketMonitor();
    }
  }

  /**
   * Drop-in fetchFn compatible with viem's `http(url, { fetchFn })`.
   * Enforces URL policy + tunnel readiness before dispatching; never falls back to clearnet.
   */
  readonly fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const rawUrl =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;

    // 1. Validate protocol (HTTPS-only), no literal IPv4/IPv6, host allowlist
    const parsed = this.guard.validateTargetUrl(rawUrl);

    // 2. Fail-closed check: tunnel MUST be ready
    if (!this.ready) {
      this.guard.record(
        'blocked',
        'TUNNEL_NOT_READY',
        rawUrl,
        parsed.hostname,
        `Refused request because transport state is "${this.tunnelState}" (fail-closed, no clearnet fallback)`,
      );
      throw new MixGuardBypassError(
        'TUNNEL_NOT_READY',
        rawUrl,
        `Mixnet tunnel is not ready (state=${this.tunnelState}); failing closed without clearnet fallback`,
      );
    }

    if (this.mode === 'REAL_NYM_MIXNET') {
      const state = await getTunnelState();
      this.tunnelState = state.state;
      if (state.state !== 'ready') {
        this.ready = false;
        this.guard.record(
          'blocked',
          'TUNNEL_NOT_READY',
          rawUrl,
          parsed.hostname,
          `Live Nym tunnel degraded to state="${state.state}"; failing closed`,
        );
        throw new MixGuardBypassError(
          'TUNNEL_NOT_READY',
          rawUrl,
          `Nym tunnel is no longer ready (state=${state.state})`,
        );
      }
    }

    // 3. Disallow implicit redirects that could bounce to a non-allowlisted host
    const headers = new Headers(init?.headers);
    if (!headers.has('accept')) {
      headers.set('accept', 'application/json');
    }

    const reqInit: RequestInit = {
      ...init,
      headers,
      redirect: 'error',
      signal: init?.signal ?? AbortSignal.timeout(this.timeoutMs),
    };

    this.guard.record(
      'allowed',
      'MIXNET_ROUTED',
      rawUrl,
      parsed.hostname,
      `Dispatched via ${this.mode}`,
    );
    this.routedRequests += 1;

    if (this.mode === 'REAL_NYM_MIXNET') {
      return await mixFetch(parsed.toString(), reqInit);
    }
    if (this.mode === 'SOCKS5H_PROXY') {
      return await fetchViaSocks5h(this.socks5h!, parsed, reqInit);
    }
    return await this.mockHandler!(parsed, reqInit);
  };

  getStatus(): TransportStatus {
    const blockedRequests = this.guard
      .getAuditLog()
      .filter((e) => e.action === 'blocked').length;

    return {
      mode: this.mode,
      ready: this.ready,
      tunnelState: this.tunnelState,
      startupLatencyMs: this.startupLatencyMs,
      routedRequests: this.routedRequests,
      blockedRequests,
      directSocketBypasses: this.guard.getSocketBypasses().length,
      allowedHosts: [...this.guard.allowedHosts],
      coverTrafficEnabled: !this.nymOpts.disableCoverTraffic,
      poissonTrafficEnabled: !this.nymOpts.disablePoissonTraffic,
      forceTls: this.nymOpts.forceTls ?? true,
    };
  }
}
