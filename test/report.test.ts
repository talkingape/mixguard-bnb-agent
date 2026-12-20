import assert from 'node:assert/strict';
import test from 'node:test';
import {
  computeLatencyStats,
  generateRoutingReport,
  maskClearnetIp,
  renderRoutingReportMarkdown,
} from '../src/report.ts';
import { MixGuardTransport } from '../src/transport.ts';
import { createMockBscHandler } from './helpers.ts';

test('computeLatencyStats computes min, P50, P95, P99, mean, max accurately', () => {
  const stats = computeLatencyStats([120, 450, 200, 900, 310]);
  assert.equal(stats.count, 5);
  assert.equal(stats.minMs, 120);
  assert.equal(stats.p50Ms, 310);
  assert.equal(stats.p95Ms, 900);
  assert.equal(stats.p99Ms, 900);
  assert.equal(stats.maxMs, 900);
  assert.equal(stats.meanMs, 396);
});

test('maskClearnetIp masks only last IPv4 octet', () => {
  assert.equal(maskClearnetIp('203.0.113.184'), '203.0.113.xxx');
});

test('generateRoutingReport produces PASS verdict, 5/5 blocked bypasses, IP divergence, and Markdown', async () => {
  const mockHandler = createMockBscHandler();
  const transport = new MixGuardTransport({
    mode: 'MOCK_MIXNET_TEST',
    installGlobalGuards: true,
    mockHandler,
  });
  await transport.connect();

  try {
    const baselineFetch: typeof globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
      if (url.hostname === 'api.ipify.org') {
        return new Response(JSON.stringify({ ip: '203.0.113.77' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return mockHandler(url, init);
    }) as typeof globalThis.fetch;

    const report = await generateRoutingReport({
      transport,
      samples: 2,
      allowDirectBaseline: true,
      redactClearnetIp: true,
      baselineFetch,
    });

    assert.equal(report.summaryVerdict, 'PASS');
    assert.equal(report.measurementKind, 'OFFLINE_MOCK_TEST');
    assert.equal(report.sourceIpComparison.mixnetExitIp, '198.51.100.42');
    assert.equal(report.sourceIpComparison.clearnetBaselineIp, '203.0.113.xxx');
    assert.equal(report.sourceIpComparison.ipDiverged, true);
    assert.equal(report.flowBenchmarks.length, 4);
    assert.equal(report.bypassPreventionAudit.passedChecks, 5);
    assert.equal(report.bypassPreventionAudit.totalChecks, 5);
    assert.equal(report.bypassPreventionAudit.directSocketBypassesObserved, 0);
    assert.equal(report.bnbStackProof.eip155SignatureVerified, true);
    assert.equal(report.bnbStackProof.eip712IntentVerified, true);

    const md = renderRoutingReportMarkdown(report);
    assert.ok(md.includes('## 1. Source-IP Positive Proof'));
    assert.ok(md.includes('## 2. Network-Flow Coverage Matrix'));
    assert.ok(md.includes('## 3. End-to-End BNB Chain Flow Latency Comparison'));
    assert.ok(md.includes('## 4. Bypass Detection & Fail-Closed Prevention Audit'));
    assert.ok(md.includes('198.51.100.42'));
  } finally {
    await transport.disconnect();
  }
});
