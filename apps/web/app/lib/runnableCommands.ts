'use client';
import { apiFetch, getAccess } from './auth';

export type CommandParamSpec = {
  key: string;
  label: string;
  defaultValue: string;
  placeholder?: string;
};

export type CommandRunResult = {
  ok: boolean;
  status: number | null;
  elapsedMs: number;
  endpoint: string;
  output: string;
  note?: string;
};

export type RunnableCommandSpec = {
  id: string;
  endpointLabel: string;
  needsAuth: boolean;
  needsAttestation?: boolean;
  params?: CommandParamSpec[];
  run: (values: Record<string, string>) => Promise<CommandRunResult>;
};

async function resolveContext(): Promise<{
  deviceId: string;
  firmwareId: string;
  sessionId: string;
  attestationId: string;
}> {
  const attestationId = typeof window !== 'undefined' ? localStorage.getItem('sf_att') ?? '' : '';
  const sessionId = typeof window !== 'undefined' ? localStorage.getItem('sf_last_session') ?? '' : '';
  let deviceId = '';
  let firmwareId = '';
  try {
    const [dr, fr] = await Promise.all([apiFetch('/v1/devices'), apiFetch('/v1/firmware')]);
    if (dr.ok) {
      const dj = (await dr.json()) as { devices?: { id: string }[] };
      deviceId = dj.devices?.[0]?.id ?? '';
    }
    if (fr.ok) {
      const fj = (await fr.json()) as { firmware?: { id: string }[] };
      firmwareId = fj.firmware?.[0]?.id ?? '';
    }
  } catch {
    /* caller handles missing IDs honestly */
  }
  return { deviceId, firmwareId, sessionId, attestationId };
}

function nowMs(): number {
  return typeof performance !== 'undefined' ? performance.now() : Date.now();
}

function pretty(data: unknown): string {
  try {
    const s = JSON.stringify(data, null, 2);
    return s.length > 6000 ? `${s.slice(0, 6000)}\n… (truncated)` : s;
  } catch {
    return String(data);
  }
}

async function execJson(
  path: string,
  init: RequestInit,
  attestationId?: string,
  t0 = nowMs(),
): Promise<CommandRunResult> {
  const headers: Record<string, string> = {
    ...(init.headers as Record<string, string> | undefined),
  };
  if (attestationId) headers['x-attestation-id'] = attestationId;
  const r = await apiFetch(path, { ...init, headers });
  const body = await r.json().catch(() => ({ error: `Non-JSON response (HTTP ${r.status})` }));
  return {
    ok: r.ok,
    status: r.status,
    elapsedMs: Math.round((nowMs() - t0) * 10) / 10,
    endpoint: `${init.method ?? 'GET'} ${path}`,
    output: pretty(body),
  };
}

export const RUNNABLE_COMMANDS: Record<string, RunnableCommandSpec> = {
  'atk-fuzz': {
    id: 'atk-fuzz',
    endpointLabel: 'POST /v1/emulator/sessions/:id/fuzz-zero-day',
    needsAuth: true,
    needsAttestation: true,
    params: [{ key: 'vector', label: 'Vector', defaultValue: 'all', placeholder: 'all | stack-overflow | format-string | heap-uaf | auth-bypass' }],
    run: async (vals) => {
      const t0 = nowMs();
      const ctx = await resolveContext();
      const sid = vals.sessionId?.trim() || ctx.sessionId;
      if (!sid) {
        return { ok: false, status: null, elapsedMs: Math.round(nowMs() - t0), endpoint: 'POST /v1/emulator/sessions/:id/fuzz-zero-day', output: 'No active twin session ID found. Launch a twin on /emulator or /lab first.' };
      }
      if (!ctx.attestationId) {
        return { ok: false, status: null, elapsedMs: Math.round(nowMs() - t0), endpoint: `POST /v1/emulator/sessions/${sid}/fuzz-zero-day`, output: 'Missing x-attestation-id (sf_att). Mint one on /devices first.' };
      }
      return execJson(`/v1/emulator/sessions/${encodeURIComponent(sid)}/fuzz-zero-day`, { method: 'POST', body: JSON.stringify({ vector: vals.vector || 'all' }) }, ctx.attestationId, t0);
    },
  },
  'atk-hunt': {
    id: 'atk-hunt',
    endpointLabel: 'POST /v1/ops/zero-day/hunt',
    needsAuth: true,
    needsAttestation: true,
    params: [{ key: 'probeText', label: 'Probe', defaultValue: 'strcpy(buf, getenv("QUERY_STRING")); system(buf);' }],
    run: async (vals) => {
      const t0 = nowMs();
      const ctx = await resolveContext();
      if (!ctx.deviceId || !ctx.attestationId) {
        return { ok: false, status: null, elapsedMs: Math.round(nowMs() - t0), endpoint: 'POST /v1/ops/zero-day/hunt', output: 'Requires a registered device and x-attestation-id (mint on /devices).' };
      }
      return execJson('/v1/ops/zero-day/hunt', { method: 'POST', body: JSON.stringify({ deviceId: ctx.deviceId, probeText: vals.probeText || '' }) }, ctx.attestationId, t0);
    },
  },
  'atk-record': {
    id: 'atk-record',
    endpointLabel: 'POST /v1/ops/device-tests/record',
    needsAuth: true,
    params: [{ key: 'name', label: 'Test name', defaultValue: 'Manual TLV Bounds Check' }],
    run: async (vals) => {
      const t0 = nowMs();
      const ctx = await resolveContext();
      if (!ctx.deviceId) {
        return { ok: false, status: null, elapsedMs: Math.round(nowMs() - t0), endpoint: 'POST /v1/ops/device-tests/record', output: 'Requires at least one registered device on /devices.' };
      }
      return execJson(
        '/v1/ops/device-tests/record',
        {
          method: 'POST',
          body: JSON.stringify({
            deviceId: ctx.deviceId,
            kind: 'attack-sim',
            name: vals.name || 'Manual TLV Bounds Check',
            verdict: 'EXECUTED — recorded from live CLI console',
            severity: 'high',
            cvss: 7.5,
            steps: ['Triggered via ManualCommandPanel live runner'],
          }),
        },
        undefined,
        t0,
      );
    },
  },
  'int-run': {
    id: 'int-run',
    endpointLabel: 'POST /v1/pipeline/runs',
    needsAuth: true,
    needsAttestation: true,
    run: async () => {
      const t0 = nowMs();
      const ctx = await resolveContext();
      if (!ctx.firmwareId || !ctx.attestationId) {
        return { ok: false, status: null, elapsedMs: Math.round(nowMs() - t0), endpoint: 'POST /v1/pipeline/runs', output: 'Requires an uploaded firmware image and x-attestation-id.' };
      }
      return execJson('/v1/pipeline/runs', { method: 'POST', body: JSON.stringify({ firmwareId: ctx.firmwareId }) }, ctx.attestationId, t0);
    },
  },
  'dev-probe': {
    id: 'dev-probe',
    endpointLabel: 'GET /v1/system/connected-devices',
    needsAuth: true,
    run: async () => execJson('/v1/system/connected-devices', { method: 'GET' }),
  },
  'dev-register': {
    id: 'dev-register',
    endpointLabel: 'POST /v1/devices + /v1/attestations',
    needsAuth: true,
    params: [
      { key: 'name', label: 'Device name', defaultValue: 'CLI-Bench-Target' },
      { key: 'transport', label: 'Transport', defaultValue: 'usb', placeholder: 'usb | wifi | ble | uart | jtag' },
    ],
    run: async (vals) => {
      const t0 = nowMs();
      const dr = await apiFetch('/v1/devices', {
        method: 'POST',
        body: JSON.stringify({
          name: (vals.name || 'CLI-Bench-Target').slice(0, 64),
          transport: vals.transport || 'usb',
          fingerprint: `cli-${Date.now().toString(36)}`,
        }),
      });
      const dj = (await dr.json().catch(() => ({}))) as { id?: string; error?: string };
      if (!dr.ok || !dj.id) {
        return { ok: false, status: dr.status, elapsedMs: Math.round(nowMs() - t0), endpoint: 'POST /v1/devices', output: pretty(dj) };
      }
      const ar = await apiFetch('/v1/attestations', {
        method: 'POST',
        body: JSON.stringify({
          deviceId: dj.id,
          scope: 'bench static+twin verification',
          legalBasis: 'Registered from live CLI console',
        }),
      });
      const aj = (await ar.json().catch(() => ({}))) as { id?: string };
      if (ar.ok && aj.id && typeof window !== 'undefined') {
        localStorage.setItem('sf_att', aj.id);
      }
      return {
        ok: ar.ok,
        status: ar.status,
        elapsedMs: Math.round(nowMs() - t0),
        endpoint: 'POST /v1/devices → POST /v1/attestations',
        output: pretty({ device: dj, attestation: aj }),
        note: aj.id ? 'Saved new attestation ID to browser session (sf_att).' : undefined,
      };
    },
  },
  'emu-boot': {
    id: 'emu-boot',
    endpointLabel: 'POST /v1/emulator/sessions + /snapshots',
    needsAuth: true,
    needsAttestation: true,
    params: [{ key: 'arch', label: 'Arch', defaultValue: 'arm', placeholder: 'arm | aarch64 | mipsel' }],
    run: async (vals) => {
      const t0 = nowMs();
      const ctx = await resolveContext();
      if (!ctx.attestationId) {
        return { ok: false, status: null, elapsedMs: Math.round(nowMs() - t0), endpoint: 'POST /v1/emulator/sessions', output: 'Missing x-attestation-id (mint on /devices first).' };
      }
      const payload: Record<string, unknown> = { arch: vals.arch || 'arm', memoryMb: 256 };
      if (ctx.firmwareId) payload.firmwareId = ctx.firmwareId;
      if (ctx.deviceId) payload.deviceId = ctx.deviceId;
      const sr = await apiFetch('/v1/emulator/sessions', {
        method: 'POST',
        headers: { 'x-attestation-id': ctx.attestationId },
        body: JSON.stringify(payload),
      });
      const sj = (await sr.json().catch(() => ({}))) as { id?: string };
      if (!sr.ok || !sj.id) {
        return { ok: false, status: sr.status, elapsedMs: Math.round(nowMs() - t0), endpoint: 'POST /v1/emulator/sessions', output: pretty(sj) };
      }
      if (typeof window !== 'undefined') localStorage.setItem('sf_last_session', sj.id);
      const snapR = await apiFetch(`/v1/emulator/sessions/${encodeURIComponent(sj.id)}/snapshots`, {
        method: 'POST',
        headers: { 'x-attestation-id': ctx.attestationId },
        body: JSON.stringify({ note: 'clean-boot-baseline' }),
      });
      const snapJ = await snapR.json().catch(() => ({}));
      return {
        ok: sr.ok,
        status: sr.status,
        elapsedMs: Math.round(nowMs() - t0),
        endpoint: `POST /v1/emulator/sessions → /snapshots`,
        output: pretty({ session: sj, baselineSnapshot: snapJ }),
        note: `Saved active session ID (${sj.id}) to sf_last_session.`,
      };
    },
  },
  'aud-ep': {
    id: 'aud-ep',
    endpointLabel: 'POST /v1/ops/pentest/run',
    needsAuth: true,
    needsAttestation: true,
    params: [
      { key: 'ports', label: 'Ports', defaultValue: '443, 8883' },
      { key: 'tlsVersion', label: 'TLS', defaultValue: 'TLSv1.3' },
    ],
    run: async (vals) => {
      const t0 = nowMs();
      const ctx = await resolveContext();
      if (!ctx.deviceId || !ctx.attestationId) {
        return { ok: false, status: null, elapsedMs: Math.round(nowMs() - t0), endpoint: 'POST /v1/ops/pentest/run', output: 'Requires a registered device and x-attestation-id (mint on /devices).' };
      }
      const openPorts = (vals.ports || '443, 8883')
        .split(/[\s,]+/)
        .map((s) => parseInt(s, 10))
        .filter((n) => Number.isFinite(n) && n >= 1 && n <= 65535);
      return execJson(
        '/v1/ops/pentest/run',
        { method: 'POST', body: JSON.stringify({ deviceId: ctx.deviceId, openPorts, tlsVersion: vals.tlsVersion || 'TLSv1.3', secureBootEnabled: true }) },
        ctx.attestationId,
        t0,
      );
    },
  },
  'rad-verify': {
    id: 'rad-verify',
    endpointLabel: 'POST /v1/ops/cve/verify',
    needsAuth: true,
    params: [{ key: 'cveId', label: 'CVE ID', defaultValue: 'CVE-2024-3094' }],
    run: async (vals) =>
      execJson('/v1/ops/cve/verify', {
        method: 'POST',
        body: JSON.stringify({ cveId: (vals.cveId || 'CVE-2024-3094').trim() }),
      }),
  },
  'rad-check': {
    id: 'rad-check',
    endpointLabel: 'POST /v1/radar/check',
    needsAuth: true,
    params: [
      { key: 'pkg', label: 'Package', defaultValue: 'openssl' },
      { key: 'version', label: 'Version', defaultValue: '3.0.1' },
    ],
    run: async (vals) =>
      execJson('/v1/radar/check', {
        method: 'POST',
        body: JSON.stringify({
          firmwareRef: 'cli-check',
          sbom: [{ name: vals.pkg || 'openssl', version: vals.version || '3.0.1' }],
          advisories: [
            {
              id: 'CVE-2023-0286',
              summary: 'X.400 type confusion',
              affected: [{ name: 'openssl', versionEnd: '3.0.8', versionEndType: 'excluding' }],
              epss: 0.62,
            },
          ],
        }),
      }),
  },
  'cop-scan': {
    id: 'cop-scan',
    endpointLabel: 'POST /v1/copilot/automate (vuln+0day scan)',
    needsAuth: true,
    params: [{ key: 'probeText', label: 'Probe', defaultValue: 'char buf[32]; gets(buf);' }],
    run: async (vals) =>
      execJson('/v1/copilot/automate', {
        method: 'POST',
        body: JSON.stringify({
          playbook: 'vulnerability-bug-zeroday-scan',
          includeSelfScan: true,
          probeText: vals.probeText || 'char buf[32]; gets(buf);',
        }),
      }),
  },
  'cop-triage': {
    id: 'cop-triage',
    endpointLabel: 'POST /v1/copilot/automate (triage-and-verify)',
    needsAuth: true,
    run: async () =>
      execJson('/v1/copilot/automate', {
        method: 'POST',
        body: JSON.stringify({ playbook: 'triage-and-verify' }),
      }),
  },
  'tel-verify': {
    id: 'tel-verify',
    endpointLabel: 'GET /v1/ops/audit/verify + POST /v1/ops/self-scan/run',
    needsAuth: true,
    run: async () => {
      const t0 = nowMs();
      const [ar, sr] = await Promise.all([
        apiFetch('/v1/ops/audit/verify'),
        apiFetch('/v1/ops/self-scan/run', { method: 'POST', body: JSON.stringify({}) }),
      ]);
      const [aj, sj] = await Promise.all([
        ar.json().catch(() => ({ status: ar.status })),
        sr.json().catch(() => ({ status: sr.status })),
      ]);
      return {
        ok: ar.ok && sr.ok,
        status: sr.status,
        elapsedMs: Math.round((nowMs() - t0) * 10) / 10,
        endpoint: 'GET /v1/ops/audit/verify + POST /v1/ops/self-scan/run',
        output: pretty({ auditChain: aj, selfScan: sj }),
      };
    },
  },
  'tel-lb': {
    id: 'tel-lb',
    endpointLabel: 'POST /v1/ops/load-balancer/config',
    needsAuth: true,
    params: [{ key: 'strategy', label: 'Strategy', defaultValue: 'weighted-response-time', placeholder: 'least-connections | round-robin | weighted-response-time' }],
    run: async (vals) =>
      execJson('/v1/ops/load-balancer/config', {
        method: 'POST',
        body: JSON.stringify({ strategy: vals.strategy || 'weighted-response-time' }),
      }),
  },
  'rep-dossier': {
    id: 'rep-dossier',
    endpointLabel: 'GET /v1/ops/reports/dossier',
    needsAuth: true,
    run: async () => execJson('/v1/ops/reports/dossier', { method: 'GET' }),
  },
};

export async function runLiveCommand(
  spec: RunnableCommandSpec,
  values: Record<string, string>,
): Promise<CommandRunResult> {
  const t0 = nowMs();
  try {
    if (spec.needsAuth) {
      const tok = await getAccess();
      if (!tok) {
        return {
          ok: false,
          status: 401,
          elapsedMs: Math.round((nowMs() - t0) * 10) / 10,
          endpoint: spec.endpointLabel,
          output: 'Sign in at /login first to execute live authenticated API commands.',
        };
      }
    }
    return await spec.run(values);
  } catch (e) {
    return {
      ok: false,
      status: null,
      elapsedMs: Math.round((nowMs() - t0) * 10) / 10,
      endpoint: spec.endpointLabel,
      output: `Execution failed: ${(e as Error).message}`,
    };
  }
}
