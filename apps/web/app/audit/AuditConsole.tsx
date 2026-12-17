'use client';
import { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { Badge, Card, Empty, glassGlow } from '../components/ui';
import ProcessBanner from '../components/ProcessBanner';
import ManualCommandPanel from '../components/ManualCommandPanel';
import MultiPageWorkspace from '../components/MultiPageWorkspace';
import { AttestField, SessionChip } from '../components/Gate';
import { apiFetch, getAccess } from '../lib/auth';
import { triggerHaptic } from '../lib/xrControls';

type Device = { id: string; name: string; transport: string };

type EndpointReport = {
  deviceId: string;
  transport: string;
  auditedAt: string;
  overallPosture: 'hardened' | 'needs-remediation' | 'critical-exposure';
  trafficRiskScore: number;
  protocolFindingsCount: number;
  checks: { vector: string; status: 'pass' | 'fail' | 'warn'; severity: string; detail: string; remediation: string }[];
};

type NetworkReport = {
  anomalies: { id: string; deviceId: string; severity: string; category: string; detail: string; remediation: string }[];
  riskScore: number;
  checkedFlows: number;
};

export default function AuditConsole() {
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [att, setAtt] = useState('');
  const [devices, setDevices] = useState<Device[]>([]);
  const [deviceId, setDeviceId] = useState('');
  const [portsInput, setPortsInput] = useState('443, 8883');
  const [tlsVersion, setTlsVersion] = useState('TLSv1.3');
  const [secureBoot, setSecureBoot] = useState(true);
  const [epReport, setEpReport] = useState<EndpointReport | null>(null);

  // Network telemetry flow inputs
  const [dstHost, setDstHost] = useState('10.0.0.10');
  const [dstPort, setDstPort] = useState(8883);
  const [protocol, setProtocol] = useState<'https' | 'mqtt' | 'coap' | 'modbus' | 'telnet' | 'tcp' | 'udp' | 'http' | 'ble'>('mqtt');
  const [bytesOut, setBytesOut] = useState(2048);
  const [bytesIn, setBytesIn] = useState(512);
  const [encrypted, setEncrypted] = useState(true);
  const [failedAuth, setFailedAuth] = useState(0);
  const [netReport, setNetReport] = useState<NetworkReport | null>(null);

  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  useEffect(() => {
    setAtt(localStorage.getItem('sf_att') ?? '');
    void (async () => {
      const tok = await getAccess();
      setSignedIn(!!tok);
      if (!tok) return;
      const r = await apiFetch('/v1/devices');
      if (r.ok) {
        const j = (await r.json()) as { devices?: Device[] };
        const list = j.devices ?? [];
        setDevices(list);
        if (list[0]?.id) setDeviceId(list[0].id);
      }
    })();
  }, []);

  const runEndpointAudit = async () => {
    if (!deviceId) {
      setErr('Register and select a real device first.');
      return;
    }
    setBusy(true);
    setErr('');
    triggerHaptic('select');
    try {
      const attId = att || localStorage.getItem('sf_att') || '';
      if (!attId) throw new Error('Attestation id required — mint one at /devices.');
      const openPorts = portsInput
        .split(',')
        .map((s) => parseInt(s.trim(), 10))
        .filter((n) => Number.isFinite(n) && n >= 1 && n <= 65535);
      const r = await apiFetch('/v1/ops/pentest/run', {
        method: 'POST',
        headers: { 'x-attestation-id': attId },
        body: JSON.stringify({
          deviceId,
          openPorts,
          tlsVersion: tlsVersion.trim() || undefined,
          secureBootEnabled: secureBoot,
        }),
      });
      const j = await r.json();
      if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
      setEpReport(j as EndpointReport);
      triggerHaptic((j as EndpointReport).overallPosture === 'critical-exposure' ? 'alert' : 'success');
    } catch (e) {
      setErr((e as Error).message);
      triggerHaptic('alert');
    } finally {
      setBusy(false);
    }
  };

  const runNetworkAudit = async () => {
    setBusy(true);
    setErr('');
    triggerHaptic('select');
    try {
      const attId = att || localStorage.getItem('sf_att') || '';
      if (!attId) throw new Error('Attestation id required — mint one at /devices.');
      const r = await apiFetch('/v1/ops/audit/network', {
        method: 'POST',
        headers: { 'x-attestation-id': attId },
        body: JSON.stringify({
          flows: [
            {
              srcDeviceId: deviceId || 'unassigned-endpoint',
              dstHost: dstHost.trim() || '127.0.0.1',
              dstPort: Number(dstPort),
              protocol,
              bytesOut: Number(bytesOut),
              bytesIn: Number(bytesIn),
              encrypted,
              failedAuthCount: Number(failedAuth),
              timestamp: new Date().toISOString(),
            },
          ],
        }),
      });
      const j = await r.json();
      if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
      setNetReport(j as NetworkReport);
      triggerHaptic((j as NetworkReport).anomalies.length > 0 ? 'alert' : 'success');
    } catch (e) {
      setErr((e as Error).message);
      triggerHaptic('alert');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ProcessBanner
        moduleTag="ENDPOINT & NETWORK AUDIT"
        title="Attestation-Gated Endpoint Pentest & Network Telemetry Anomaly Pipeline"
        summary="Evaluates registered IoT devices against physical debug port exposure, TLS protocol hygiene, and Secure Boot enforcement while inspecting traffic flows for cleartext leakage and credential brute-force bursts."
        engines={['Endpoint Pentest', 'Protocol State Guard', 'Flow Anomaly Engine']}
        inputsLabel="Attested deviceId, open ports, TLS version, Secure Boot state & traffic flows"
        outputsLabel="Hardening posture grade, per-vector check verdicts & remediation actions"
        steps={[
          { label: 'Verify Scope', detail: 'Validate active organization session and x-attestation-id authorization.' },
          { label: 'Endpoint Probe', detail: 'Assess open service/debug ports, TLS cipher version, and Secure Boot Root of Trust.' },
          { label: 'Flow Analysis', detail: 'Detect unencrypted protocols, anomalous byte spikes, and failed auth bursts.' },
          { label: 'Remediate', detail: 'Emit prioritized remediation playbooks for every failed vector or flow anomaly.' },
        ]}
      />
      <Card style={{ marginTop: 0 }}>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          <SessionChip signedIn={signedIn} cta="Sign in to audit endpoints" />
          <AttestField att={att} onChange={setAtt} />
        </div>
        {err && <p role="alert" style={{ color: '#f87171', fontSize: 13, margin: '10px 0 0' }}>{err}</p>}
      </Card>

      <MultiPageWorkspace
        label="Endpoint & Network Audit sub-pages"
        pages={[
          {
            id: 'endpoint',
            label: 'Endpoint Pentest',
            category: 'Hardening',
            tone: epReport ? (epReport.overallPosture === 'hardened' ? 'green' : 'rose') : 'cyan',
            badge: epReport ? epReport.overallPosture.toUpperCase() : undefined,
            summary: 'Audit physical debug ports, TLS versions, and Secure Boot RoT enforcement on attested endpoints.',
            render: () => (
              <motion.div initial={false} animate={{ opacity: 1, y: 0 }}>
                <Card style={{ marginTop: 0 }}>
                  <h2 style={{ margin: '0 0 6px' }}>Endpoint Security &amp; Pentest</h2>
                  <p style={{ color: '#94a3b8', fontSize: 13, margin: '0 0 12px' }}>
                    Verify attested device exposure across physical debug ports, service ports, TLS posture, Secure Boot, and protocol state machines.
                  </p>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))', gap: 12 }}>
                    <div>
                      <label className="sf-field-label" htmlFor="sf-audit-device">Target Registered Device</label>
                      <select id="sf-audit-device" className="sf-input" value={deviceId} onChange={(e) => setDeviceId(e.target.value)} aria-label="Target device">
                        {devices.length === 0 ? (
                          <option value="">No registered devices — add one at /devices</option>
                        ) : (
                          devices.map((d) => (
                            <option key={d.id} value={d.id}>
                              {d.name} ({d.transport.toUpperCase()})
                            </option>
                          ))
                        )}
                      </select>
                    </div>
                    <div>
                      <label className="sf-field-label" htmlFor="sf-audit-ports">Observed Open Ports (comma-separated)</label>
                      <input id="sf-audit-ports" className="sf-input" value={portsInput} onChange={(e) => setPortsInput(e.target.value)} placeholder="e.g. 23, 443, 1883" />
                    </div>
                    <div>
                      <label className="sf-field-label" htmlFor="sf-audit-tls">Negotiated TLS / Cipher Profile</label>
                      <input id="sf-audit-tls" className="sf-input" value={tlsVersion} onChange={(e) => setTlsVersion(e.target.value)} placeholder="e.g. TLSv1.3 or TLSv1.0" />
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', justifyContent: 'flex-end', gap: 8 }}>
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, color: '#cbd5e1', minHeight: 38 }}>
                        <input type="checkbox" checked={secureBoot} onChange={(e) => setSecureBoot(e.target.checked)} />
                        Secure Boot &amp; RoT enforcement active
                      </label>
                    </div>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 12 }}>
                    <button type="button" className="sf-btn sf-btn-accent" disabled={busy || signedIn !== true || !deviceId} onClick={() => void runEndpointAudit()}>
                      {busy ? 'Auditing…' : 'Run Endpoint Security Audit'}
                    </button>
                  </div>
                  {epReport && (
                    <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: 12, marginTop: 14 }}>
                      <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 8 }}>
                        <Badge tone={epReport.overallPosture === 'hardened' ? 'green' : epReport.overallPosture === 'needs-remediation' ? 'amber' : 'rose'}>
                          {epReport.overallPosture.toUpperCase()}
                        </Badge>
                        <span style={{ fontSize: 12, color: '#94a3b8' }}>{epReport.checks.length} checks</span>
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12.5 }}>
                        {epReport.checks.map((c) => (
                          <div key={c.vector} style={{ padding: 8, borderRadius: 8, background: 'rgba(15,23,42,0.55)' }}>
                            <b>{c.vector}</b> [{c.status}] — {c.detail}
                            <div style={{ color: '#94a3b8', fontSize: 11.5, marginTop: 2 }}>Remediation: {c.remediation}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </Card>
              </motion.div>
            ),
          },
          {
            id: 'network',
            label: 'Network Flow Telemetry',
            category: 'Traffic',
            tone: netReport ? (netReport.anomalies.length > 0 ? 'rose' : 'green') : 'amber',
            badge: netReport ? `${netReport.anomalies.length} alerts` : undefined,
            summary: 'Analyze cleartext protocol leaks, failed auth bursts, and anomalous egress byte volume.',
            render: () => (
              <motion.div initial={false} animate={{ opacity: 1, y: 0 }}>
                <Card style={{ marginTop: 0 }}>
                  <h2 style={{ margin: '0 0 6px' }}>IoT Network Flow Telemetry Audit</h2>
                  <p style={{ color: '#94a3b8', fontSize: 13, margin: '0 0 12px' }}>
                    Inspect device traffic flows for cleartext protocols, brute-force authentication bursts, and anomalous outbound spikes.
                  </p>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 12 }}>
                    <div>
                      <label className="sf-field-label" htmlFor="sf-net-host">Destination Host / Broker IP</label>
                      <input id="sf-net-host" className="sf-input" value={dstHost} onChange={(e) => setDstHost(e.target.value)} placeholder="Destination host" />
                    </div>
                    <div>
                      <label className="sf-field-label" htmlFor="sf-net-port">Destination Port</label>
                      <input id="sf-net-port" className="sf-input" type="number" value={dstPort} onChange={(e) => setDstPort(Number(e.target.value))} placeholder="Port" />
                    </div>
                    <div>
                      <label className="sf-field-label" htmlFor="sf-net-proto">Wire Protocol</label>
                      <select id="sf-net-proto" className="sf-input" value={protocol} onChange={(e) => setProtocol(e.target.value as typeof protocol)}>
                        {['mqtt', 'https', 'coap', 'modbus', 'telnet', 'tcp', 'udp', 'http', 'ble'].map((p) => (
                          <option key={p} value={p}>{p.toUpperCase()}</option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="sf-field-label" htmlFor="sf-net-fail">Failed Auth Attempts</label>
                      <input id="sf-net-fail" className="sf-input" type="number" value={failedAuth} onChange={(e) => setFailedAuth(Number(e.target.value))} placeholder="Failed auth count" />
                    </div>
                    <div>
                      <label className="sf-field-label" htmlFor="sf-net-out">Egress Bytes (Out)</label>
                      <input id="sf-net-out" className="sf-input" type="number" value={bytesOut} onChange={(e) => setBytesOut(Number(e.target.value))} placeholder="Bytes out" />
                    </div>
                    <div>
                      <label className="sf-field-label" htmlFor="sf-net-in">Ingress Bytes (In)</label>
                      <input id="sf-net-in" className="sf-input" type="number" value={bytesIn} onChange={(e) => setBytesIn(Number(e.target.value))} placeholder="Bytes in" />
                    </div>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginTop: 12 }}>
                    <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, color: '#cbd5e1' }}>
                      <input type="checkbox" checked={encrypted} onChange={(e) => setEncrypted(e.target.checked)} />
                      Transport encrypted (TLS / DTLS / SSH)
                    </label>
                    <button type="button" className="sf-btn sf-btn-accent" disabled={busy || signedIn !== true} onClick={() => void runNetworkAudit()}>
                      Analyze Network Flow
                    </button>
                  </div>
                  {!netReport ? (
                    <div style={{ marginTop: 14 }}>
                      <Empty title="No flow evaluated yet" hint="Submit real flow telemetry above to flag cleartext or brute-force anomalies." />
                    </div>
                  ) : (
                    <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: 12, marginTop: 14 }}>
                      <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 8 }}>
                        <Badge tone={netReport.riskScore >= 35 ? 'rose' : netReport.riskScore > 0 ? 'amber' : 'green'}>
                          RISK {netReport.riskScore}/100
                        </Badge>
                        <span style={{ fontSize: 12, color: '#94a3b8' }}>{netReport.anomalies.length} anomaly/anomalies</span>
                      </div>
                      {netReport.anomalies.map((a) => (
                        <div key={a.id} style={{ padding: 8, borderRadius: 8, background: 'rgba(15,23,42,0.55)', marginTop: 6, fontSize: 12.5 }}>
                          <b>{a.category}</b> [{a.severity}]: {a.detail}
                          <div style={{ color: '#94a3b8', fontSize: 11.5, marginTop: 2 }}>Remediation: {a.remediation}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </Card>
              </motion.div>
            ),
          },
          {
            id: 'cli',
            label: 'Manual Audit CLI',
            category: 'CLI',
            tone: 'neutral',
            summary: 'Copyable endpoint pentest and flow telemetry API curl snippets for CI/CD integration.',
            render: () => <ManualCommandPanel compact moduleKey="audit" />,
          },
        ]}
      />
    </div>
  );
}
