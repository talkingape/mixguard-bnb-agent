import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';

export interface Socks5hProxyConfig {
  proxyHost: string;
  proxyPort: number;
  timeoutMs?: number;
}

/**
 * Establishes a RFC 1928 SOCKS5h tunnel using ATYP=0x03 (DOMAINNAME) so DNS resolution
 * happens remotely on the SOCKS5 exit (e.g. nym-socks5-client) and NEVER leaks to local DNS.
 */
export function openSocks5hTunnel(
  proxy: Socks5hProxyConfig,
  targetHost: string,
  targetPort: number,
): Promise<net.Socket> {
  const timeoutMs = proxy.timeoutMs ?? 30_000;

  return new Promise((resolve, reject) => {
    const socket = net.createConnection({
      host: proxy.proxyHost,
      port: proxy.proxyPort,
    });

    let settled = false;
    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(err);
    };

    socket.setTimeout(timeoutMs, () => {
      fail(new Error(`SOCKS5h proxy connection timed out after ${timeoutMs}ms`));
    });

    socket.once('error', (err) => {
      fail(new Error(`SOCKS5h proxy unreachable (${proxy.proxyHost}:${proxy.proxyPort}): ${err.message}`));
    });

    let stage: 'greeting' | 'connect' = 'greeting';
    let buf: Buffer<ArrayBufferLike> = Buffer.alloc(0);

    socket.once('connect', () => {
      // VER=5, NMETHODS=1, METHOD=0x00 (NO AUTHENTICATION REQUIRED)
      socket.write(Buffer.from([0x05, 0x01, 0x00]));
    });

    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);

      if (stage === 'greeting') {
        if (buf.length < 2) return;
        if (buf[0] !== 0x05 || buf[1] !== 0x00) {
          return fail(new Error(`SOCKS5h handshake rejected (ver=${buf[0]}, method=${buf[1]})`));
        }
        buf = buf.subarray(2);
        stage = 'connect';

        const hostBytes = Buffer.from(targetHost, 'utf8');
        if (hostBytes.length === 0 || hostBytes.length > 255) {
          return fail(new Error(`Invalid SOCKS5h target hostname length: ${hostBytes.length}`));
        }
        // VER=5, CMD=0x01 (CONNECT), RSV=0x00, ATYP=0x03 (DOMAINNAME -> remote DNS!)
        const req = Buffer.alloc(4 + 1 + hostBytes.length + 2);
        req[0] = 0x05;
        req[1] = 0x01;
        req[2] = 0x00;
        req[3] = 0x03;
        req[4] = hostBytes.length;
        hostBytes.copy(req, 5);
        req.writeUInt16BE(targetPort, 5 + hostBytes.length);
        socket.write(req);
      }

      if (stage === 'connect') {
        if (buf.length < 4) return;
        const ver = buf[0];
        const rep = buf[1];
        const atyp = buf[3];
        if (ver !== 0x05) {
          return fail(new Error(`Unexpected SOCKS5h reply version: ${ver}`));
        }
        if (rep !== 0x00) {
          return fail(new Error(`SOCKS5h CONNECT failed with reply code 0x${rep.toString(16)}`));
        }

        let needed = 0;
        if (atyp === 0x01) {
          needed = 4 + 4 + 2;
        } else if (atyp === 0x03) {
          if (buf.length < 5) return;
          needed = 4 + 1 + buf[4] + 2;
        } else if (atyp === 0x04) {
          needed = 4 + 16 + 2;
        } else {
          return fail(new Error(`Unsupported SOCKS5h ATYP in reply: 0x${atyp.toString(16)}`));
        }

        if (buf.length < needed) return;

        const leftover = buf.subarray(needed);
        socket.off('data', onData);
        socket.setTimeout(0);
        if (leftover.length > 0) {
          socket.unshift(leftover);
        }
        settled = true;
        resolve(socket);
      }
    };

    socket.on('data', onData);
  });
}

/**
 * Performs an HTTPS (or explicitly allowed HTTP) request strictly through a SOCKS5h tunnel
 * using remote DNS resolution (ATYP=0x03). Never touches OS DNS or clearnet sockets.
 */
export async function fetchViaSocks5h(
  proxy: Socks5hProxyConfig,
  url: URL,
  init?: RequestInit,
): Promise<Response> {
  const isHttps = url.protocol === 'https:';
  const port = url.port ? Number(url.port) : isHttps ? 443 : 80;
  const rawSocket = await openSocks5hTunnel(proxy, url.hostname, port);

  const socket: net.Socket | tls.TLSSocket = isHttps
    ? tls.connect({
        socket: rawSocket,
        servername: url.hostname,
      })
    : rawSocket;

  const method = (init?.method ?? 'GET').toUpperCase();
  const headers: Record<string, string> = {
    host: url.host,
    connection: 'close',
    accept: 'application/json',
  };

  if (init?.headers) {
    const h = new Headers(init.headers);
    h.forEach((value, key) => {
      headers[key.toLowerCase()] = value;
    });
  }

  let bodyBuf: Buffer | undefined;
  if (init?.body !== undefined && init?.body !== null) {
    if (typeof init.body === 'string') {
      bodyBuf = Buffer.from(init.body, 'utf8');
    } else if (init.body instanceof Uint8Array) {
      bodyBuf = Buffer.from(init.body);
    } else if (init.body instanceof ArrayBuffer) {
      bodyBuf = Buffer.from(init.body);
    } else {
      bodyBuf = Buffer.from(String(init.body), 'utf8');
    }
    headers['content-length'] = String(bodyBuf.byteLength);
  }

  return new Promise((resolve, reject) => {
    const transport = isHttps ? https : http;
    const req = transport.request(
      {
        hostname: url.hostname,
        port,
        path: `${url.pathname}${url.search}`,
        method,
        headers,
        createConnection: () => socket,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const responseHeaders = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (Array.isArray(v)) {
              for (const item of v) responseHeaders.append(k, item);
            } else if (typeof v === 'string') {
              responseHeaders.set(k, v);
            }
          }
          const payload = Buffer.concat(chunks);
          resolve(
            new Response(payload, {
              status: res.statusCode ?? 500,
              statusText: res.statusMessage ?? '',
              headers: responseHeaders,
            }),
          );
        });
      },
    );

    req.setTimeout(proxy.timeoutMs ?? 30_000, () => {
      req.destroy(new Error('SOCKS5h HTTP request timed out'));
    });

    req.once('error', (err) => {
      socket.destroy();
      reject(err);
    });

    if (bodyBuf) {
      req.write(bodyBuf);
    }
    req.end();
  });
}
