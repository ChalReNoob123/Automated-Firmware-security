// Bounded in-memory + sessionStorage ring buffer (max 20 runs) bridging
// Safe Terminal Attack Simulator executions directly to /reports without
// requiring authentication or hardware attestation for sandboxed fixture runs.

export const MAX_SIM_RUNS = 20;
const MAX_SUMMARY_LINES = 40;
const STORAGE_KEY = 'sf_sim_sessions_v1';

export type SimExecutionMode = 'sandboxed-fixture' | 'attested-twin';

export type SimScenarioOutcome = {
  id: string;
  name: string;
  severity: 'critical' | 'high' | 'medium';
  arch: 'arm' | 'aarch64' | 'mipsel';
  cwe: string;
  cvePrecedent: string;
  cvss: number;
  fixtureTarget: string;
  verdict: string;
  stepsExecuted: string[];
  remediationSteps: string[];
};

export type SimCvePrecedent = {
  cveId: string;
  cwe: string;
  cvss: number;
  matchKind?: string;
  confirmedZeroDay?: boolean;
};

export type SimSessionRun = {
  id: string;
  timestamp: string;
  mode: SimExecutionMode;
  targetLabel: string;
  deviceId: string | null;
  firmwareId: string | null;
  sessionId: string | null;
  severity: 'critical' | 'high' | 'medium';
  verdict: string;
  scenarios: SimScenarioOutcome[];
  cves: SimCvePrecedent[];
  terminalSummary: string[];
};

export type RecordSimRunInput = Omit<SimSessionRun, 'id' | 'timestamp'> & {
  id?: string;
  timestamp?: string;
};

let memoryRuns: SimSessionRun[] = [];
let hydratedFromStorage = false;
let runSeq = 0;
const listeners = new Set<() => void>();

function hasBrowserSessionStorage(): boolean {
  return typeof window !== 'undefined' && typeof window.sessionStorage !== 'undefined';
}

function readFromSessionStorage(): SimSessionRun[] {
  if (!hasBrowserSessionStorage()) return [];
  try {
    const raw = window.sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item): item is SimSessionRun => Boolean(item && typeof item === 'object' && typeof item.id === 'string' && Array.isArray(item.scenarios)))
      .slice(0, MAX_SIM_RUNS);
  } catch {
    return [];
  }
}

function writeToSessionStorage(runs: SimSessionRun[]): void {
  if (!hasBrowserSessionStorage()) return;
  try {
    window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(runs.slice(0, MAX_SIM_RUNS)));
  } catch {
    /* ignore storage quota or privacy-mode errors */
  }
}

function ensureHydrated(): void {
  if (hydratedFromStorage || !hasBrowserSessionStorage()) return;
  hydratedFromStorage = true;
  const stored = readFromSessionStorage();
  if (stored.length > 0 && memoryRuns.length === 0) {
    memoryRuns = stored;
  }
}

function notify(): void {
  for (const fn of listeners) {
    try {
      fn();
    } catch {
      /* listener errors never break ring state */
    }
  }
}

export function getSimRuns(): SimSessionRun[] {
  ensureHydrated();
  return [...memoryRuns];
}

export function recordSimRun(input: RecordSimRunInput): SimSessionRun {
  ensureHydrated();
  runSeq += 1;
  const id = input.id?.trim() || `sim-${Date.now()}-${runSeq}`;
  const timestamp = input.timestamp?.trim() || new Date().toISOString();
  const entry: SimSessionRun = {
    ...input,
    id,
    timestamp,
    terminalSummary: input.terminalSummary.slice(-MAX_SUMMARY_LINES),
  };

  memoryRuns = [entry, ...memoryRuns.filter((r) => r.id !== entry.id)].slice(0, MAX_SIM_RUNS);
  writeToSessionStorage(memoryRuns);
  notify();
  return entry;
}

export function clearSimRuns(): void {
  memoryRuns = [];
  hydratedFromStorage = true;
  if (hasBrowserSessionStorage()) {
    try {
      window.sessionStorage.removeItem(STORAGE_KEY);
    } catch {
      /* ignore */
    }
  }
  notify();
}

export function subscribeSimRuns(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
