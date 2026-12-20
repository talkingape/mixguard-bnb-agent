import dc from 'node:diagnostics_channel';
import { isIP } from 'node:net';

export type GuardReasonCode =
  | 'INVALID_URL'
  | 'PLAINTEXT_HTTP_FORBIDDEN'
  | 'UNSUPPORTED_PROTOCOL'
  | 'IP_LITERAL_FORBIDDEN'
  | 'IPV6_FORBIDDEN'
  | 'HOST_NOT_ALLOWLISTED'
  | 'TUNNEL_NOT_READY'
  | 'DIRECT_FETCH_BYPASS_BLOCKED'
  | 'DIRECT_SOCKET_BYPASS_DETECTED'
  | 'REDIRECT_FORBIDDEN';

export class MixGuardBypassError extends Error {
  readonly code: GuardReasonCode;
  readonly targetUrl: string;

  constructor(code: GuardReasonCode, targetUrl: string, message: string) {
    super(`[MixGuard:${code}] ${message} (target=${targetUrl})`);
    this.name = 'MixGuardBypassError';
    this.code = code;
    this.targetUrl = targetUrl;
  }
}

export interface GuardAuditEvent {
  timestamp: string;
  action: 'allowed' | 'blocked' | 'socket_leak_detected';
  reasonCode: GuardReasonCode | 'MIXNET_ROUTED';
  targetUrl: string;
  hostname: string;
  detail: string;
}

export interface SocketBypassRecord {
  timestamp: string;
  host: string;
  port?: number;
  detail: string;
}

export interface BypassGuardOptions {
  allowedHosts: readonly string[];
  allowPlaintextHttp?: boolean;
  failClosed?: boolean;
}

/**
 * Fail-closed URL policy validator + dual-layer Node.js bypass monitor:
 * 1) Active enforcement on globalThis.fetch (throws MixGuardBypassError on direct routed-host calls)
 * 2) Passive OS-socket detection via Node.js `net.client.socket` diagnostics_channel (Nym official Node.js check)
 */
export class BypassGuard {
  readonly allowedHosts: Set<string>;
  readonly allowPlaintextHttp: boolean;
  readonly failClosed: boolean;

  private readonly auditLog: GuardAuditEvent[] = [];
  private readonly socketBypasses: SocketBypassRecord[] = [];
  private watchingSockets = false;
  private socketChannelHandler: ((message: unknown) => void) | null = null;
  private originalFetch: typeof globalThis.fetch | null = null;
  private fetchGuardSuspended = false;

  constructor(options: BypassGuardOptions) {
    this.allowedHosts = new Set(options.allowedHosts.map((h) => h.toLowerCase()));
    this.allowPlaintextHttp = options.allowPlaintextHttp ?? false;
    this.failClosed = options.failClosed ?? true;
  }

  validateTargetUrl(rawUrl: string): URL {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      this.record('blocked', 'INVALID_URL', rawUrl, '', 'Malformed URL rejected');
      throw new MixGuardBypassError('INVALID_URL', rawUrl, 'Malformed target URL');
    }

    const hostname = parsed.hostname.toLowerCase();

    if (parsed.protocol === 'http:') {
      if (!this.allowPlaintextHttp) {
        this.record(
          'blocked',
          'PLAINTEXT_HTTP_FORBIDDEN',
          rawUrl,
          hostname,
          'Plaintext HTTP is forbidden because IPR exit nodes can inspect unencrypted traffic',
        );
        throw new MixGuardBypassError(
          'PLAINTEXT_HTTP_FORBIDDEN',
          rawUrl,
          'Plaintext HTTP rejected; HTTPS is required over Nym mixnet IPR exits',
        );
      }
    } else if (parsed.protocol !== 'https:') {
      this.record('blocked', 'UNSUPPORTED_PROTOCOL', rawUrl, hostname, `Protocol ${parsed.protocol} rejected`);
      throw new MixGuardBypassError(
        'UNSUPPORTED_PROTOCOL',
        rawUrl,
        `Unsupported protocol ${parsed.protocol}`,
      );
    }

    // Reject IPv6 brackets and literal IPs to prevent DNS bypass or local-network SSRF
    const bareHost = hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
    const ipVersion = isIP(bareHost);
    if (ipVersion === 6) {
      this.record('blocked', 'IPV6_FORBIDDEN', rawUrl, hostname, 'IPv6 literal target blocked');
      throw new MixGuardBypassError('IPV6_FORBIDDEN', rawUrl, 'IPv6 literal targets are blocked by MixGuard');
    }
    if (ipVersion === 4) {
      this.record('blocked', 'IP_LITERAL_FORBIDDEN', rawUrl, hostname, 'IPv4 literal target blocked');
      throw new MixGuardBypassError(
        'IP_LITERAL_FORBIDDEN',
        rawUrl,
        'Literal IP targets are blocked; use allowlisted HTTPS hostnames with in-tunnel DNS',
      );
    }

    if (!this.allowedHosts.has(hostname)) {
      this.record('blocked', 'HOST_NOT_ALLOWLISTED', rawUrl, hostname, `Host ${hostname} not in allowlist`);
      throw new MixGuardBypassError(
        'HOST_NOT_ALLOWLISTED',
        rawUrl,
        `Host "${hostname}" is not in the MixGuard routed allowlist`,
      );
    }

    return parsed;
  }

  record(
    action: GuardAuditEvent['action'],
    reasonCode: GuardAuditEvent['reasonCode'],
    targetUrl: string,
    hostname: string,
    detail: string,
  ): void {
    this.auditLog.push({
      timestamp: new Date().toISOString(),
      action,
      reasonCode,
      targetUrl,
      hostname,
      detail,
    });
  }

  /**
   * Subscribes to Node.js `net.client.socket` diagnostics_channel (the official Nym Node.js bypass check).
   * Any direct TCP/TLS socket opened by the main thread to an allowlisted routed host while watching
   * is recorded as a clearnet socket bypass.
   */
  installSocketMonitor(): void {
    if (this.socketChannelHandler) {
      this.watchingSockets = true;
      return;
    }

    this.watchingSockets = true;
    this.socketChannelHandler = (msg: unknown) => {
      if (!this.watchingSockets || !msg || typeof msg !== 'object') return;
      const socket = (msg as { socket?: Record<string, unknown> }).socket;
      if (!socket || typeof socket.once !== 'function') return;

      const checkHost = () => {
        if (!this.watchingSockets) return;
        const candidates = [
          typeof socket._host === 'string' ? socket._host : '',
          typeof socket.servername === 'string' ? socket.servername : '',
          typeof socket.remoteAddress === 'string' ? socket.remoteAddress : '',
        ]
          .map((s) => s.toLowerCase())
          .filter(Boolean);

        for (const host of candidates) {
          if (this.allowedHosts.has(host)) {
            const port = typeof socket.remotePort === 'number' ? socket.remotePort : undefined;
            this.socketBypasses.push({
              timestamp: new Date().toISOString(),
              host,
              port,
              detail: `Direct OS TCP/TLS socket opened to routed host "${host}" bypassing Nym mixnet`,
            });
            this.record(
              'socket_leak_detected',
              'DIRECT_SOCKET_BYPASS_DETECTED',
              `tcp://${host}${port ? `:${port}` : ''}`,
              host,
              'Detected via node:diagnostics_channel net.client.socket',
            );
            break;
          }
        }
      };

      // Check immediately on creation and again on connect when servername/remotePort is populated
      checkHost();
      (socket.once as (ev: string, fn: () => void) => void)('connect', checkHost);
    };

    dc.subscribe('net.client.socket', this.socketChannelHandler);
  }

  uninstallSocketMonitor(): void {
    this.watchingSockets = false;
    if (this.socketChannelHandler) {
      dc.unsubscribe('net.client.socket', this.socketChannelHandler);
      this.socketChannelHandler = null;
    }
  }

  /**
   * Wraps globalThis.fetch so accidental direct clearnet requests to routed hosts fail closed.
   * Note: Nym's internal bootstrap calls (e.g. validator.nymtech.net) are NOT in allowedHosts,
   * so they continue to work as documented clearnet exceptions.
   */
  installGlobalFetchGuard(): void {
    if (this.originalFetch) return;
    const nativeFetch = globalThis.fetch.bind(globalThis);
    this.originalFetch = nativeFetch;

    globalThis.fetch = ((input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
      if (!this.fetchGuardSuspended) {
        const urlStr =
          typeof input === 'string'
            ? input
            : input instanceof URL
              ? input.toString()
              : input.url;
        try {
          const parsed = new URL(urlStr);
          const host = parsed.hostname.toLowerCase();
          if (this.allowedHosts.has(host)) {
            this.record(
              'blocked',
              'DIRECT_FETCH_BYPASS_BLOCKED',
              urlStr,
              host,
              'Intercepted direct globalThis.fetch() call to a mixnet-routed host',
            );
            if (this.failClosed) {
              return Promise.reject(
                new MixGuardBypassError(
                  'DIRECT_FETCH_BYPASS_BLOCKED',
                  urlStr,
                  `Direct clearnet fetch to routed host "${host}" is blocked; route via MixGuardTransport`,
                ),
              );
            }
          }
        } catch {
          // Non-URL input falls through to native fetch validation
        }
      }
      return nativeFetch(input, init);
    }) as typeof globalThis.fetch;
  }

  uninstallGlobalFetchGuard(): void {
    if (this.originalFetch) {
      globalThis.fetch = this.originalFetch;
      this.originalFetch = null;
    }
  }

  /**
   * Explicitly executes an opt-in baseline function outside the guard window (benchmark only).
   */
  async withBaselineExemption<T>(fn: () => Promise<T>): Promise<T> {
    const prevWatch = this.watchingSockets;
    const prevSuspend = this.fetchGuardSuspended;
    this.watchingSockets = false;
    this.fetchGuardSuspended = true;
    try {
      return await fn();
    } finally {
      this.watchingSockets = prevWatch;
      this.fetchGuardSuspended = prevSuspend;
    }
  }

  getAuditLog(): readonly GuardAuditEvent[] {
    return [...this.auditLog];
  }

  getSocketBypasses(): readonly SocketBypassRecord[] {
    return [...this.socketBypasses];
  }

  clearAudit(): void {
    this.auditLog.length = 0;
    this.socketBypasses.length = 0;
  }
}
