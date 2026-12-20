import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import test from 'node:test';
import { BypassGuard, MixGuardBypassError } from '../src/bypass-guard.ts';
import { BSC_TESTNET_RPC } from '../src/config.ts';
import { fetchViaSocks5h } from '../src/socks5h.ts';
import { MixGuardTransport } from '../src/transport.ts';

test('MixGuardTransport rejects plaintext HTTP, IPv4, IPv6, and unauthorized domains', async () => {
  const transport = new MixGuardTransport({
    mode: 'MOCK_MIXNET_TEST',
    installGlobalGuards: false,
    mockHandler: () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
  });
  await transport.connect();

  await assert.rejects(
    () => transport.fetch('http://bsc-testnet-rpc.publicnode.com'),
    (err: unknown) => err instanceof MixGuardBypassError && err.code === 'PLAINTEXT_HTTP_FORBIDDEN',
  );

  await assert.rejects(
    () => transport.fetch('https://1.1.1.1/dns-query'),
    (err: unknown) => err instanceof MixGuardBypassError && err.code === 'IP_LITERAL_FORBIDDEN',
  );

  await assert.rejects(
    () => transport.fetch('https://[2606:4700:4700::1111]/dns-query'),
    (err: unknown) => err instanceof MixGuardBypassError && err.code === 'IPV6_FORBIDDEN',
  );

  await assert.rejects(
    () => transport.fetch('https://untrusted-tracker.example.com/pixel'),
    (err: unknown) => err instanceof MixGuardBypassError && err.code === 'HOST_NOT_ALLOWLISTED',
  );

  const okRes = await transport.fetch(BSC_TESTNET_RPC, { method: 'POST', body: '{}' });
  assert.equal(okRes.status, 200);
  assert.equal(transport.getStatus().routedRequests, 1);
  assert.equal(transport.getStatus().blockedRequests, 4);

  await transport.disconnect();
});

test('MixGuardTransport fails closed when tunnel is uninitialized or disconnected', async () => {
  const transport = new MixGuardTransport({
    mode: 'MOCK_MIXNET_TEST',
    installGlobalGuards: false,
    mockHandler: () => new Response('should-not-run'),
  });

  await assert.rejects(
    () => transport.fetch(BSC_TESTNET_RPC),
    (err: unknown) => err instanceof MixGuardBypassError && err.code === 'TUNNEL_NOT_READY',
  );

  await transport.connect();
  await transport.disconnect();

  await assert.rejects(
    () => transport.fetch(BSC_TESTNET_RPC),
    (err: unknown) => err instanceof MixGuardBypassError && err.code === 'TUNNEL_NOT_READY',
  );
});

test('BypassGuard blocks direct globalThis.fetch to routed hosts and detects OS socket leaks', async () => {
  const guard = new BypassGuard({
    allowedHosts: ['bsc-testnet-rpc.publicnode.com', 'localhost'],
    failClosed: true,
  });

  guard.installGlobalFetchGuard();
  guard.installSocketMonitor();

  try {
    // 1. Direct fetch() to a routed BSC RPC host MUST be blocked
    await assert.rejects(
      () => globalThis.fetch(BSC_TESTNET_RPC),
      (err: unknown) =>
        err instanceof MixGuardBypassError && err.code === 'DIRECT_FETCH_BYPASS_BLOCKED',
    );

    // 2. Direct OS TCP socket opened to a watched host MUST be detected via net.client.socket
    const server = net.createServer((sock) => sock.end());
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as net.AddressInfo;

    const clientSock = net.createConnection({ host: 'localhost', port: addr.port });
    await new Promise<void>((resolve) => clientSock.once('close', () => resolve()));
    await new Promise<void>((resolve) => server.close(() => resolve()));

    const leaks = guard.getSocketBypasses();
    assert.ok(leaks.length >= 1, 'Expected net.client.socket monitor to record direct socket bypass');
    assert.equal(leaks[0].host, 'localhost');
  } finally {
    guard.uninstallGlobalFetchGuard();
    guard.uninstallSocketMonitor();
  }
});

test('SOCKS5h transport sends ATYP=0x03 DOMAINNAME (remote DNS) and fails closed on unreachable proxy', async () => {
  // Start a local HTTP target and a minimal RFC 1928 SOCKS5h server that inspects ATYP=0x03
  const httpTarget = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ routedVia: 'socks5h-remote-dns' }));
  });
  await new Promise<void>((resolve) => httpTarget.listen(0, '127.0.0.1', resolve));
  const targetPort = (httpTarget.address() as net.AddressInfo).port;

  let observedAtyp = -1;
  let observedDomain = '';

  const socksServer = net.createServer((client) => {
    let stage = 0;
    client.on('data', (chunk) => {
      if (stage === 0) {
        // Greeting -> reply NO AUTH
        stage = 1;
        client.write(Buffer.from([0x05, 0x00]));
      } else if (stage === 1) {
        stage = 2;
        observedAtyp = chunk[3];
        const domainLen = chunk[4];
        observedDomain = chunk.subarray(5, 5 + domainLen).toString('utf8');
        // Forward to local HTTP target regardless of unresolvable fake hostname
        const upstream = net.createConnection({ host: '127.0.0.1', port: targetPort }, () => {
          // Reply success (VER=5, REP=0, RSV=0, ATYP=1, 127.0.0.1:0)
          client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
          client.pipe(upstream);
          upstream.pipe(client);
        });
      }
    });
  });
  await new Promise<void>((resolve) => socksServer.listen(0, '127.0.0.1', resolve));
  const socksPort = (socksServer.address() as net.AddressInfo).port;

  try {
    // Use an unresolvable .invalid domain to prove local DNS is NEVER touched
    const res = await fetchViaSocks5h(
      { proxyHost: '127.0.0.1', proxyPort: socksPort, timeoutMs: 5000 },
      new URL(`http://bsc-hidden-rpc.invalid:${targetPort}/rpc`),
      { method: 'GET' },
    );
    assert.equal(res.status, 200);
    const body = (await res.json()) as { routedVia: string };
    assert.equal(body.routedVia, 'socks5h-remote-dns');
    assert.equal(observedAtyp, 0x03, 'SOCKS5h must send ATYP=0x03 DOMAINNAME for remote DNS');
    assert.equal(observedDomain, 'bsc-hidden-rpc.invalid');
  } finally {
    await new Promise<void>((resolve) => socksServer.close(() => resolve()));
    await new Promise<void>((resolve) => httpTarget.close(() => resolve()));
  }

  // Fail closed when SOCKS5h proxy port is closed
  await assert.rejects(
    () =>
      fetchViaSocks5h(
        { proxyHost: '127.0.0.1', proxyPort: socksPort, timeoutMs: 2000 },
        new URL('https://bsc-testnet-rpc.publicnode.com'),
      ),
    /SOCKS5h proxy unreachable/,
  );
});
