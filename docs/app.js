(function () {
  const report = window.MIXGUARD_REPORT;
  const reportMd = window.MIXGUARD_REPORT_MD || '';

  if (!report) {
    document.getElementById('sim-output').textContent =
      'No report-data.js loaded yet. Run `npm run report:live` to generate live Nym Mixnet telemetry.';
    return;
  }

  const esc = (s) =>
    String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');

  // Header pills
  const pillMode = document.getElementById('pill-mode');
  pillMode.textContent = `${report.measurementKind} · ${report.mixnetTunnel.package}`;

  const pillVerdict = document.getElementById('pill-verdict');
  pillVerdict.textContent = `AUDIT: ${report.summaryVerdict}`;
  pillVerdict.classList.add(report.summaryVerdict === 'PASS' ? 'pass' : 'fail');

  // KPIs
  document.getElementById('kpi-coverage').textContent = `${report.networkFlowCoverage.coveragePercent}%`;
  document.getElementById('kpi-coverage-sub').textContent =
    `${report.networkFlowCoverage.mixnetCoveredFlows}/${report.networkFlowCoverage.totalApplicationFlows} app flows over Nym · ${report.networkFlowCoverage.clearnetExceptions.length} documented exceptions`;

  const ipComp = report.sourceIpComparison;
  document.getElementById('kpi-ip-proof').textContent = ipComp.ipDiverged ? 'IP DIVERGED' : ipComp.mixnetExitIp;
  document.getElementById('kpi-ip-sub').textContent =
    `Exit ${ipComp.mixnetExitIp} vs Clearnet ${ipComp.clearnetBaselineIp || 'N/A'}`;

  const bypass = report.bypassPreventionAudit;
  document.getElementById('kpi-bypass').textContent = `${bypass.passedChecks}/${bypass.totalChecks}`;
  document.getElementById('kpi-socket-sub').textContent =
    `Direct OS socket leaks (net.client.socket): ${bypass.directSocketBypassesObserved}`;

  document.getElementById('kpi-bnb-block').textContent = `#${Number(report.bnbStackProof.sampleBlockNumber).toLocaleString()}`;
  document.getElementById('kpi-bnb-sub').textContent =
    `EIP-155: ${report.bnbStackProof.eip155SignatureVerified ? 'OK' : 'FAIL'} · EIP-712: ${report.bnbStackProof.eip712IntentVerified ? 'OK' : 'FAIL'} · ${report.bnbStackProof.bep20ContractVerified.split(' ')[0]}`;

  document.getElementById('tunnel-config-tag').textContent =
    `forceTls=${report.mixnetTunnel.forceTls} · coverTraffic=${report.mixnetTunnel.coverTrafficEnabled} · startup=${report.mixnetTunnel.startupLatencyMs ?? 'N/A'}ms`;

  document.getElementById('report-meta-line').textContent =
    `Generated ${report.generatedAt} · Node ${report.nodeVersion} · Mode: ${report.measurementKind}`;

  // Coverage table
  const covTbody = document.getElementById('coverage-tbody');
  covTbody.innerHTML = report.networkFlowCoverage.flows
    .map(
      (f) => `
      <tr>
        <td><code>${esc(f.id)}</code></td>
        <td><strong>${esc(f.name)}</strong></td>
        <td><span class="badge badge-green">${esc(f.route)}</span></td>
        <td><code>${esc(f.defaultEndpoint)}</code></td>
        <td>${esc(f.bnbStackUsed.join(', '))}</td>
        <td>${esc(f.privacyBenefit)}</td>
      </tr>`,
    )
    .join('');

  // Clearnet exceptions table
  const exTbody = document.getElementById('exceptions-tbody');
  exTbody.innerHTML = report.networkFlowCoverage.clearnetExceptions
    .map(
      (ex) => `
      <tr>
        <td><code>${esc(ex.id)}</code></td>
        <td><code>${esc(ex.endpoint)}</code></td>
        <td>${esc(ex.reason)}</td>
        <td><strong>Exposed:</strong> ${esc(ex.dataExposed)}<br/><strong>Mitigation:</strong> ${esc(ex.mitigation)}</td>
      </tr>`,
    )
    .join('');

  // Source-IP comparison cards
  document.getElementById('ip-compare-grid').innerHTML = `
    <div class="ip-card">
      <div class="ip-card-title">Nym Mixnet IPR Exit IP</div>
      <div class="ip-card-val accent-green">${esc(ipComp.mixnetExitIp)}</div>
      <div class="muted">Echo latency: ${esc(ipComp.mixnetEchoLatencyMs)} ms via 3-hop Sphinx tunnel</div>
    </div>
    <div class="ip-card">
      <div class="ip-card-title">Direct Clearnet Baseline IP</div>
      <div class="ip-card-val accent-blue">${esc(ipComp.clearnetBaselineIp || 'Not Run')}</div>
      <div class="muted">Echo latency: ${ipComp.clearnetEchoLatencyMs !== null ? `${esc(ipComp.clearnetEchoLatencyMs)} ms` : 'N/A'}</div>
    </div>
    <div class="ip-card">
      <div class="ip-card-title">Positive Routing Proof</div>
      <div class="ip-card-val accent-gold">${ipComp.ipDiverged === true ? 'VERIFIED (DIFFERS)' : 'CHECK LOG'}</div>
      <div class="muted">${esc(ipComp.note)}</div>
    </div>
  `;

  // Latency bar chart
  const maxLatency = Math.max(
    100,
    ...report.flowBenchmarks.flatMap((b) => [b.mixnet.p50Ms, b.clearnetBaseline ? b.clearnetBaseline.p50Ms : 0]),
  );

  document.getElementById('latency-chart').innerHTML = report.flowBenchmarks
    .map((b) => {
      const clearP50 = b.clearnetBaseline ? b.clearnetBaseline.p50Ms : 0;
      const mixP50 = b.mixnet.p50Ms;
      const clearPct = Math.max(2, Math.round((clearP50 / maxLatency) * 100));
      const mixPct = Math.max(4, Math.round((mixP50 / maxLatency) * 100));
      return `
        <div class="bar-row">
          <div class="bar-row-head">
            <strong>${esc(b.flowName)}</strong>
            <span class="muted">Clearnet P50: ${clearP50} ms · Mixnet P50: ${mixP50} ms (${b.overheadRatio ? `${b.overheadRatio}x` : 'N/A'})</span>
          </div>
          <div class="bar-track" title="Clearnet P50: ${clearP50} ms">
            <div class="bar-fill bar-clearnet" style="width:${clearPct}%"></div>
          </div>
          <div class="bar-track" title="Nym Mixnet P50: ${mixP50} ms">
            <div class="bar-fill bar-mixnet" style="width:${mixPct}%"></div>
          </div>
        </div>
      `;
    })
    .join('');

  // Benchmark table
  document.getElementById('benchmark-tbody').innerHTML = report.flowBenchmarks
    .map((b) => {
      const baseStr = b.clearnetBaseline
        ? `${b.clearnetBaseline.p50Ms} / ${b.clearnetBaseline.p95Ms} / ${b.clearnetBaseline.p99Ms} ms`
        : 'N/A';
      const mixStr = `${b.mixnet.p50Ms} / ${b.mixnet.p95Ms} / ${b.mixnet.p99Ms} ms`;
      const ov = b.overheadMs !== null ? `+${b.overheadMs} ms (${b.overheadRatio}x)` : 'N/A';
      let snap = '';
      if (b.flowId === 'bsc_rpc_query') {
        snap = `Block #${b.sampleOutput.blockNumber} · ${b.sampleOutput.token?.symbol || 'WBNB'} · ${b.sampleOutput.gasPriceGwei} gwei`;
      } else if (b.flowId === 'bsc_private_tx_builder') {
        snap = `EIP-155 recovered=${b.sampleOutput.signatureValid} · estGas=${b.sampleOutput.estimatedGas}`;
      } else if (b.flowId === 'agent_contract_intel') {
        snap = `${b.sampleOutput.decision?.verdict || 'OK'} · ${b.sampleOutput.bytecodeBytes}B · BNB $${b.sampleOutput.bnbPriceUsd}`;
      } else if (b.flowId === 'bnb_defi_oracle_price') {
        snap = `${b.sampleOutput.symbol} = $${b.sampleOutput.priceUsd}`;
      }
      return `
        <tr>
          <td><strong>${esc(b.flowName)}</strong></td>
          <td>${esc(b.mixnet.count)}</td>
          <td><code>${esc(baseStr)}</code></td>
          <td><code>${esc(mixStr)}</code></td>
          <td><span class="badge badge-gold">${esc(ov)}</span></td>
          <td>${esc(snap)}</td>
        </tr>
      `;
    })
    .join('');

  // Bypass audit table
  document.getElementById('audit-tbody').innerHTML = bypass.tests
    .map(
      (t) => `
      <tr>
        <td><code>${esc(t.id)}</code></td>
        <td><code>${esc(t.attackVector)}</code></td>
        <td><span class="badge badge-blue">${esc(t.reasonCode)}</span></td>
        <td><span class="badge ${t.passed ? 'badge-green' : 'badge-red'}">${t.passed ? 'BLOCKED (PASS)' : 'FAILED'}</span></td>
        <td>${esc(t.detail)}</td>
      </tr>`,
    )
    .join('');

  // Interactive simulator controls
  const simOut = document.getElementById('sim-output');
  document.querySelectorAll('[data-sim-attack]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-sim-attack');
      const found = bypass.tests.find((t) => t.id === id);
      if (!found) return;
      simOut.textContent = JSON.stringify(
        {
          event: 'MIXGUARD_BYPASS_INTERCEPTED',
          timestamp: report.generatedAt,
          checkId: found.id,
          attackVector: found.attackVector,
          enforcedAction: found.passed ? 'BLOCKED_FAIL_CLOSED' : 'FAILED',
          reasonCode: found.reasonCode,
          directSocketsOpened: bypass.directSocketBypassesObserved,
          detail: found.detail,
        },
        null,
        2,
      );
    });
  });

  document.querySelectorAll('[data-sim-flow]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-sim-flow');
      const found = report.flowBenchmarks.find((b) => b.flowId === id);
      if (!found) return;
      simOut.textContent = JSON.stringify(
        {
          event: 'CAPTURED_LIVE_NYM_MIXNET_FLOW',
          measurementKind: report.measurementKind,
          flowId: found.flowId,
          endpoint: found.endpoint,
          mixnetLatencyMs: found.mixnet,
          clearnetBaselineMs: found.clearnetBaseline,
          livePayload: found.sampleOutput,
        },
        null,
        2,
      );
    });
  });

  // Raw report viewer tabs
  const rawView = document.getElementById('raw-report-view');
  const tabMd = document.getElementById('tab-md');
  const tabJson = document.getElementById('tab-json');

  const showMd = () => {
    tabMd.classList.add('active');
    tabJson.classList.remove('active');
    rawView.textContent = reportMd;
  };
  const showJson = () => {
    tabJson.classList.add('active');
    tabMd.classList.remove('active');
    rawView.textContent = JSON.stringify(report, null, 2);
  };

  tabMd.addEventListener('click', showMd);
  tabJson.addEventListener('click', showJson);
  showMd();
})();
