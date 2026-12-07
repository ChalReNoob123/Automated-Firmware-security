'use client';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Canvas, useFrame, useThree } from '@react-three/fiber';
import { OrbitControls } from '@react-three/drei';
import * as THREE from 'three';
import { motion } from 'framer-motion';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { API_URL, apiFetch, getAccess, getMe } from '../lib/auth';
import { Badge, Card, Empty, glassGlow } from '../components/ui';
import { AttestField, SessionChip } from '../components/Gate';
import RenderBoundary from '../components/RenderBoundary';
import { createHdrCircuitMap, RoomEnvRig } from '../lib/threeEnv';
import { bindXrHapticSession, triggerHaptic } from '../lib/xrControls';
import { useQuality } from '../quality';

export type SpatialBlock = {
  id: string;
  kind: 'device' | 'finding' | 'siem' | 'watchdog' | 'graph';
  label: string;
  subtitle: string;
  severity: 'critical' | 'high' | 'medium' | 'healthy';
  position: [number, number, number];
  meta: Record<string, unknown>;
};

type GraphEdge3D = { from: [number, number, number]; to: [number, number, number] };

type Peer = {
  userId: string;
  username: string;
  selectedBlockId: string | null;
  cursor: [number, number, number];
  note?: string;
};

type EndpointAuditOut = {
  deviceId: string;
  transport: string;
  auditedAt: string;
  overallPosture: string;
  trafficRiskScore: number;
  checks: { vector: string; status: string; severity: string; detail: string; remediation: string }[];
};

const SEV_COLOR: Record<SpatialBlock['severity'], string> = {
  critical: '#f43f5e',
  high: '#f59e0b',
  medium: '#a855f7',
  healthy: '#22d3ee',
};

function XrSessionHook({ onGl }: { onGl: (gl: THREE.WebGLRenderer) => void }) {
  const gl = useThree((s) => s.gl);
  useEffect(() => {
    gl.xr.enabled = true;
    onGl(gl);
  }, [gl, onGl]);
  return null;
}

function SpatialBlockMesh({
  block,
  selected,
  reduced,
  onSelect,
}: {
  block: SpatialBlock;
  selected: boolean;
  reduced: boolean;
  onSelect: (b: SpatialBlock) => void;
}) {
  const ref = useRef<THREE.Mesh>(null);
  const ringRef = useRef<THREE.Mesh>(null);
  const color = SEV_COLOR[block.severity];

  useFrame((state, delta) => {
    if (reduced) return;
    if (ref.current) {
      ref.current.rotation.y += delta * (selected ? 0.9 : 0.32);
      ref.current.position.y = block.position[1] + Math.sin(state.clock.elapsedTime * 1.4 + block.position[0]) * 0.14;
    }
    if (ringRef.current) {
      ringRef.current.rotation.z += delta * 0.6;
    }
  });

  const scale = selected ? 1.28 : 1;
  return (
    <group position={[block.position[0], 0, block.position[2]]}>
      <mesh
        ref={ref}
        position={[0, block.position[1], 0]}
        scale={[scale, scale, scale]}
        onClick={(e) => {
          e.stopPropagation();
          onSelect(block);
        }}
      >
        {block.kind === 'device' ? (
          <boxGeometry args={[0.92, 0.92, 0.92]} />
        ) : block.kind === 'finding' ? (
          <octahedronGeometry args={[0.62, 0]} />
        ) : (
          <dodecahedronGeometry args={[0.68, 0]} />
        )}
        <meshPhysicalMaterial
          color={color}
          emissive={color}
          emissiveIntensity={selected ? 1.85 : 0.72}
          metalness={0.68}
          roughness={0.18}
          clearcoat={0.9}
          clearcoatRoughness={0.1}
          iridescence={0.45}
          envMapIntensity={1.65}
          wireframe={block.kind === 'watchdog'}
        />
      </mesh>
      {selected && (
        <mesh ref={ringRef} position={[0, block.position[1], 0]} rotation={[Math.PI / 2, 0, 0]}>
          <ringGeometry args={[0.85, 0.95, 32]} />
          <meshBasicMaterial color="#ffffff" side={THREE.DoubleSide} transparent opacity={0.85} />
        </mesh>
      )}
    </group>
  );
}

function AttackEdgeLines({ edges }: { edges: GraphEdge3D[] }) {
  const geom = useMemo(() => {
    const arr = new Float32Array(edges.length * 6);
    edges.forEach((e, i) => {
      arr[i * 6] = e.from[0];
      arr[i * 6 + 1] = e.from[1];
      arr[i * 6 + 2] = e.from[2];
      arr[i * 6 + 3] = e.to[0];
      arr[i * 6 + 4] = e.to[1];
      arr[i * 6 + 5] = e.to[2];
    });
    const g = new THREE.BufferGeometry();
    g.setAttribute('position', new THREE.BufferAttribute(arr, 3));
    return g;
  }, [edges]);
  useEffect(() => () => geom.dispose(), [geom]);
  if (!edges.length) return null;
  return (
    <lineSegments geometry={geom}>
      <lineBasicMaterial color="#a855f7" transparent opacity={0.55} />
    </lineSegments>
  );
}

function HoloCore({ alertLevel, reduced }: { alertLevel: number; reduced: boolean }) {
  const core = useRef<THREE.Mesh>(null);
  const ringA = useRef<THREE.Mesh>(null);
  const ringB = useRef<THREE.Mesh>(null);
  const color = alertLevel > 0 ? '#f43f5e' : '#22d3ee';
  const circuitMap = useMemo(() => createHdrCircuitMap(256), []);
  useEffect(() => () => circuitMap.dispose(), [circuitMap]);

  useFrame((state, delta) => {
    if (reduced) return;
    const t = state.clock.elapsedTime;
    if (core.current) {
      core.current.rotation.y += delta * 0.45;
      core.current.rotation.x = Math.sin(t * 0.4) * 0.25;
      const s = 0.72 + Math.sin(t * (alertLevel > 0 ? 3.2 : 1.4)) * 0.06;
      core.current.scale.set(s, s, s);
    }
    if (ringA.current) ringA.current.rotation.z += delta * 0.32;
    if (ringB.current) ringB.current.rotation.x -= delta * 0.24;
  });

  return (
    <group position={[0, 1.35, 0]}>
      <mesh ref={core}>
        <icosahedronGeometry args={[0.78, 1]} />
        <meshPhysicalMaterial
          color={color}
          emissive={color}
          emissiveIntensity={1.9}
          roughness={0.16}
          metalness={0.78}
          clearcoat={1}
          clearcoatRoughness={0.08}
          bumpMap={circuitMap}
          bumpScale={0.018}
          envMapIntensity={1.9}
        />
      </mesh>
      <mesh ref={ringA} rotation={[Math.PI / 2, 0, 0]}>
        <torusGeometry args={[1.45, 0.018, 12, 64]} />
        <meshBasicMaterial color={color} transparent opacity={0.48} />
      </mesh>
      <mesh ref={ringB} rotation={[0.45, 0.3, 0]}>
        <torusGeometry args={[1.95, 0.014, 12, 64]} />
        <meshBasicMaterial color="#a855f7" transparent opacity={0.35} />
      </mesh>
    </group>
  );
}

function AttackPulseParticles({ edges, reduced }: { edges: GraphEdge3D[]; reduced: boolean }) {
  const ref = useRef<THREE.Points>(null);
  const geom = useMemo(() => {
    const pos = new Float32Array(Math.max(1, edges.length) * 3);
    const g = new THREE.BufferGeometry();
    g.setAttribute('position', new THREE.BufferAttribute(pos, 3));
    return g;
  }, [edges.length]);
  useEffect(() => () => geom.dispose(), [geom]);

  useFrame((state) => {
    if (reduced || !edges.length || !ref.current) return;
    const attr = ref.current.geometry.getAttribute('position') as THREE.BufferAttribute;
    const t = state.clock.elapsedTime * 0.55;
    for (let i = 0; i < edges.length; i++) {
      const f = (t + i * 0.23) % 1;
      const e = edges[i];
      attr.setXYZ(
        i,
        e.from[0] + (e.to[0] - e.from[0]) * f,
        e.from[1] + (e.to[1] - e.from[1]) * f,
        e.from[2] + (e.to[2] - e.from[2]) * f
      );
    }
    attr.needsUpdate = true;
  });

  if (!edges.length) return null;
  return (
    <points ref={ref} geometry={geom}>
      <pointsMaterial size={0.18} color="#22d3ee" transparent opacity={0.95} blending={THREE.AdditiveBlending} depthWrite={false} />
    </points>
  );
}

const CAMERA_PRESETS: Record<'overview' | 'devices' | 'graph' | 'siem', [number, number, number]> = {
  overview: [0, 4.6, 9.6],
  devices: [0, 2.6, 6.2],
  graph: [0, 6.2, 7.6],
  siem: [-2.4, 3.2, 4.8],
};

function CameraRig({ targetPos }: { targetPos: [number, number, number] | null }) {
  const { camera } = useThree();
  const goal = useMemo(() => new THREE.Vector3(), []);
  useFrame((_, d) => {
    if (!targetPos) return;
    goal.set(targetPos[0], targetPos[1], targetPos[2]);
    camera.position.lerp(goal, Math.min(1, d * 4));
  });
  return null;
}

function PeerAvatar({ peer }: { peer: Peer }) {
  return (
    <group position={peer.cursor}>
      <mesh>
        <coneGeometry args={[0.2, 0.5, 8]} />
        <meshStandardMaterial color="#34d399" emissive="#34d399" emissiveIntensity={1.1} />
      </mesh>
    </group>
  );
}

export default function XrBlocksStudio() {
  const reduced = useSafeReducedMotion();
  const quality = useQuality();
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [username, setUsername] = useState('operator');
  const [att, setAtt] = useState('');
  const [blocks, setBlocks] = useState<SpatialBlock[]>([]);
  const [graphEdges, setGraphEdges] = useState<GraphEdge3D[]>([]);
  const [selected, setSelected] = useState<SpatialBlock | null>(null);
  const [peers, setPeers] = useState<Peer[]>([]);
  const [collabOn, setCollabOn] = useState(true);
  const [collabNote, setCollabNote] = useState('');
  const [camPreset, setCamPreset] = useState<'overview' | 'devices' | 'graph' | 'siem' | null>('overview');
  const [xrSupport, setXrSupport] = useState<'checking' | 'vr' | 'ar' | 'desktop'>('checking');
  const [xrActive, setXrActive] = useState(false);
  const [auditOut, setAuditOut] = useState<EndpointAuditOut | null>(null);
  const [auditBusy, setAuditBusy] = useState(false);
  const [err, setErr] = useState('');
  const glRef = useRef<THREE.WebGLRenderer | null>(null);
  const xrSessionRef = useRef<XRSession | null>(null);

  useEffect(() => {
    setAtt(localStorage.getItem('sf_att') ?? '');
    if (typeof navigator !== 'undefined' && 'xr' in navigator && navigator.xr) {
      void (async () => {
        try {
          if (await navigator.xr!.isSessionSupported('immersive-ar')) setXrSupport('ar');
          else if (await navigator.xr!.isSessionSupported('immersive-vr')) setXrSupport('vr');
          else setXrSupport('desktop');
        } catch {
          setXrSupport('desktop');
        }
      })();
    } else {
      setXrSupport('desktop');
    }
  }, []);

  const loadWorkspace = useCallback(async () => {
    setErr('');
    const tok = await getAccess();
    if (!tok) {
      setSignedIn(false);
      return;
    }
    setSignedIn(true);
    const me = await getMe();
    if (me?.username) setUsername(me.username);

    try {
      const [devRes, findRes, siemRes, wdRes, graphRes] = await Promise.all([
        apiFetch('/v1/devices').then((r) => (r.ok ? r.json() : { devices: [] })),
        apiFetch('/v1/findings?limit=24').then((r) => (r.ok ? r.json() : { findings: [] })),
        apiFetch('/v1/ops/siem/stream?limit=20').then((r) => (r.ok ? r.json() : { events: [], alertCount: 0 })),
        apiFetch('/v1/ops/watchdog/status').then((r) => (r.ok ? r.json() : null)),
        apiFetch('/v1/graph/latest').then((r) => (r.ok ? r.json() : null)),
      ]);

      const next: SpatialBlock[] = [];
      const devices = (devRes.devices ?? []) as { id: string; name: string; transport: string; fingerprint?: string }[];
      devices.forEach((d, i) => {
        const angle = (i / Math.max(1, devices.length)) * Math.PI * 2;
        next.push({
          id: `dev:${d.id}`,
          kind: 'device',
          label: d.name,
          subtitle: `Device · ${d.transport.toUpperCase()}`,
          severity: d.transport === 'jtag' || d.transport === 'uart' ? 'high' : 'healthy',
          position: [Math.cos(angle) * 3.4, 0.8, Math.sin(angle) * 3.4],
          meta: d,
        });
      });

      const findings = (findRes.findings ?? []) as { id: string; title: string; confidence: string; priority?: number; corroborating_engines?: string[] }[];
      findings.slice(0, 12).forEach((f, i) => {
        const angle = (i / Math.max(1, Math.min(findings.length, 12))) * Math.PI * 2 + 0.35;
        next.push({
          id: `find:${f.id}`,
          kind: 'finding',
          label: f.title.slice(0, 42),
          subtitle: `Finding · ${f.confidence}`,
          severity: f.confidence === 'Confirmed' ? 'critical' : f.confidence === 'Likely' ? 'high' : 'medium',
          position: [Math.cos(angle) * 5.6, 1.5 + (i % 3) * 0.45, Math.sin(angle) * 5.6],
          meta: f,
        });
      });

      const siemAlerts = (siemRes.alertCount ?? 0) as number;
      next.push({
        id: 'ops:siem',
        kind: 'siem',
        label: 'SIEM Hash-Chain Core',
        subtitle: `${(siemRes.events ?? []).length} events · ${siemAlerts} high/critical`,
        severity: siemAlerts > 0 ? 'high' : 'healthy',
        position: [-1.4, 2.2, 0],
        meta: siemRes,
      });

      if (wdRes) {
        next.push({
          id: 'ops:watchdog',
          kind: 'watchdog',
          label: '24/7 Watchdog Telemetry',
          subtitle: `p95 ${wdRes.metrics?.p95LatencyMs ?? 0}ms · loop ${wdRes.metrics?.eventLoopLagP99Ms ?? 0}ms`,
          severity: wdRes.healthy ? 'healthy' : 'critical',
          position: [1.4, 2.2, 0],
          meta: wdRes,
        });
      }

      const edgesOut: GraphEdge3D[] = [];
      const gNodes = ((graphRes?.graph?.nodes ?? []) as { id: string; label: string; kind: string; x?: number; y?: number; z?: number }[]).slice(0, 24);
      const posByNode = new Map<string, [number, number, number]>();
      gNodes.forEach((n, i) => {
        const pos: [number, number, number] = [
          typeof n.x === 'number' ? n.x * 0.45 : Math.cos(i) * 4,
          typeof n.y === 'number' ? Math.max(0.6, n.y * 0.35 + 2.8) : 3.2,
          typeof n.z === 'number' ? n.z * 0.45 : Math.sin(i) * 4,
        ];
        posByNode.set(n.id, pos);
        next.push({
          id: `graph:${n.id}`,
          kind: 'graph',
          label: n.label,
          subtitle: `Attack Graph · ${n.kind}`,
          severity: n.kind === 'asset' || n.kind === 'sink' ? 'critical' : n.kind === 'secret' ? 'high' : 'medium',
          position: pos,
          meta: n,
        });
      });
      for (const e of (graphRes?.graph?.edges ?? []) as { from: string; to: string }[]) {
        const from = posByNode.get(e.from);
        const to = posByNode.get(e.to);
        if (from && to) edgesOut.push({ from, to });
      }
      setGraphEdges(edgesOut);

      setBlocks(next);
      setSelected((prev) => (prev ? next.find((b) => b.id === prev.id) ?? next[0] ?? null : next[0] ?? null));
    } catch (e) {
      setErr((e as Error).message);
    }
  }, []);

  useEffect(() => {
    void loadWorkspace();
  }, [loadWorkspace]);

  // Multi-user spatial collaboration sync via WebSocket + org-scoped API + BroadcastChannel
  useEffect(() => {
    if (!signedIn || !collabOn) return;
    const bc = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('sf-xr-collab') : null;
    if (bc) {
      bc.onmessage = (ev) => {
        const msg = ev.data as Peer | undefined;
        if (msg?.userId) {
          setPeers((prev) => [...prev.filter((p) => p.userId !== msg.userId), msg]);
        }
      };
    }

    let ws: WebSocket | null = null;
    let alive = true;
    void getAccess().then((tok) => {
      if (!alive || !tok || typeof WebSocket === 'undefined') return;
      try {
        const wsBase = API_URL.replace(/^http/i, 'ws');
        ws = new WebSocket(`${wsBase}/v1/ops/ws?token=${encodeURIComponent(tok)}`);
        ws.onmessage = (ev) => {
          try {
            const msg = JSON.parse(String(ev.data)) as { type?: string; peer?: Peer };
            if (msg.type === 'spatial.peer' && msg.peer) {
              setPeers((prev) => [...prev.filter((p) => p.userId !== msg.peer!.userId), msg.peer!]);
            }
          } catch {
            /* ignore malformed frame */
          }
        };
      } catch {
        /* fallback to HTTP sync */
      }
    });

    const sync = async () => {
      const pos = selected?.position ?? [0, 1.5, 0];
      const payload = {
        username,
        selectedBlockId: selected?.id ?? null,
        cursor: [pos[0], pos[1] + 0.9, pos[2]] as [number, number, number],
        ...(collabNote.trim() ? { note: collabNote.trim() } : {}),
      };
      bc?.postMessage({ userId: 'local-tab', ...payload });
      if (ws?.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'spatial.cursor', peer: payload }));
      }
      await apiFetch('/v1/ops/spatial/presence', { method: 'POST', body: JSON.stringify(payload) }).catch(() => undefined);
      const r = await apiFetch('/v1/ops/spatial/presence').catch(() => null);
      if (r?.ok) {
        const j = (await r.json()) as { peers?: Peer[] };
        setPeers(j.peers ?? []);
      }
    };
    void sync();
    const iv = setInterval(() => void sync(), 6000);
    return () => {
      alive = false;
      clearInterval(iv);
      ws?.close();
      bc?.close();
    };
  }, [signedIn, collabOn, selected, username, collabNote]);

  const toggleXr = useCallback(async () => {
    triggerHaptic('select');
    if (xrSessionRef.current) {
      await xrSessionRef.current.end().catch(() => undefined);
      xrSessionRef.current = null;
      bindXrHapticSession(null);
      setXrActive(false);
      return;
    }
    if (!glRef.current || !navigator.xr || xrSupport === 'desktop' || xrSupport === 'checking') {
      setErr('WebXR headset/AR runtime not attached — running in 3D Spatial Desktop mode.');
      return;
    }
    try {
      const mode = xrSupport === 'ar' ? 'immersive-ar' : 'immersive-vr';
      const session = await navigator.xr.requestSession(mode, { optionalFeatures: ['local-floor', 'hand-tracking'] });
      xrSessionRef.current = session;
      bindXrHapticSession(session);
      session.addEventListener('end', () => {
        xrSessionRef.current = null;
        bindXrHapticSession(null);
        setXrActive(false);
      });
      await glRef.current.xr.setSession(session);
      setXrActive(true);
    } catch (e) {
      setErr(`WebXR launch declined: ${(e as Error).message}`);
    }
  }, [xrSupport]);

  const runSelectedDeviceAudit = useCallback(async () => {
    if (!selected || selected.kind !== 'device') return;
    setAuditBusy(true);
    setErr('');
    setAuditOut(null);
    triggerHaptic('select');
    try {
      const attId = att || localStorage.getItem('sf_att') || '';
      if (!attId) throw new Error('Attestation id required — attest the device at /devices first.');
      const devId = String(selected.meta.id ?? selected.id.replace(/^dev:/, ''));
      const r = await apiFetch('/v1/ops/pentest/run', {
        method: 'POST',
        headers: { 'x-attestation-id': attId },
        body: JSON.stringify({ deviceId: devId, tlsVersion: 'TLSv1.3', secureBootEnabled: true }),
      });
      const j = await r.json();
      if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
      setAuditOut(j as EndpointAuditOut);
      triggerHaptic((j as EndpointAuditOut).overallPosture === 'critical-exposure' ? 'alert' : 'success');
    } catch (e) {
      setErr((e as Error).message);
      triggerHaptic('alert');
    } finally {
      setAuditBusy(false);
    }
  }, [selected, att]);

  // Respond to hands-free voice commands from VoiceHapticHud
  useEffect(() => {
    const onCmd = (ev: Event) => {
      const cmd = (ev as CustomEvent<string>).detail;
      if (cmd === 'next-block' && blocks.length) {
        const idx = selected ? blocks.findIndex((b) => b.id === selected.id) : -1;
        const next = blocks[(idx + 1) % blocks.length];
        setSelected(next);
        triggerHaptic('select');
      } else if (cmd === 'toggle-collab') {
        setCollabOn((c) => !c);
        triggerHaptic('tap');
      } else if (cmd === 'run-audit') {
        void runSelectedDeviceAudit();
      } else if (cmd === 'enter-xr') {
        void toggleXr();
      }
    };
    window.addEventListener('sf-xr-command', onCmd);
    return () => window.removeEventListener('sf-xr-command', onCmd);
  }, [blocks, selected, runSelectedDeviceAudit, toggleXr]);

  const selectBlock = (b: SpatialBlock) => {
    triggerHaptic(b.severity === 'critical' ? 'alert' : 'select');
    setSelected(b);
    setAuditOut(null);
  };

  const peerList = useMemo(() => peers.filter((p) => p.username !== username), [peers, username]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <Card style={{ marginTop: 0 }}>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          <SessionChip signedIn={signedIn} cta="Sign in to launch XR Blocks" />
          <AttestField att={att} onChange={setAtt} />
          <Badge tone={xrSupport === 'desktop' ? 'cyan' : 'green'}>
            {xrActive ? 'XR SESSION LIVE' : xrSupport === 'ar' ? 'WEBXR AR READY' : xrSupport === 'vr' ? 'WEBXR VR READY' : '3D SPATIAL DESKTOP'}
          </Badge>
          <button type="button" className="sf-btn sf-btn-accent" onClick={() => void toggleXr()}>
            {xrActive ? 'Exit XR' : xrSupport === 'desktop' ? '3D Spatial Mode' : `Enter ${xrSupport.toUpperCase()}`}
          </button>
          <button type="button" className="sf-btn" onClick={() => { triggerHaptic('tap'); setCollabOn((c) => !c); }}>
            {collabOn ? `Collab Sync (${peers.length} active)` : 'Collab Off'}
          </button>
          <button type="button" className="sf-btn" onClick={() => { triggerHaptic('tap'); void loadWorkspace(); }}>
            Refresh Telemetry
          </button>
          <div style={{ display: 'flex', gap: 6, marginLeft: 'auto', flexWrap: 'wrap' }}>
            {(['overview', 'devices', 'graph', 'siem'] as const).map((p) => (
              <button
                key={p}
                type="button"
                className={camPreset === p ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                style={{ fontSize: 10.5, padding: '5px 10px' }}
                onClick={() => {
                  triggerHaptic('tap');
                  setCamPreset(p);
                }}
              >
                {p.toUpperCase()}
              </button>
            ))}
          </div>
        </div>
        {err && <p role="alert" style={{ color: '#f87171', fontSize: 13, margin: '10px 0 0' }}>{err}</p>}
      </Card>

      {signedIn === false ? (
        <Card style={{ marginTop: 0, textAlign: 'center' }}>
          <Empty title="XR Blocks requires an authenticated session" hint="Sign in to inspect your real attested IoT devices, firmware findings, and live SIEM nodes in 3D/XR space." />
          <a className="sf-btn sf-btn-accent" href="/login" style={{ marginTop: 12 }}>Sign in</a>
        </Card>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1.55fr) minmax(280px, 1fr)', gap: 16, alignItems: 'start' }}>
          <Card style={{ marginTop: 0, padding: 0, overflow: 'hidden', minHeight: 460, position: 'relative' }}>
            <div style={{ width: '100%', height: 500, position: 'relative' }}>
              <RenderBoundary label="XrBlocksStudio">
                <Canvas
                  camera={{ position: [0, 4.6, 9.6], fov: 50 }}
                  dpr={quality.dpr}
                  gl={{ antialias: true, alpha: false, powerPreference: 'high-performance' }}
                >
                  <color attach="background" args={['#020617']} />
                  <RoomEnvRig intensity={0.7} exposure={1.08} />
                  <ambientLight intensity={0.65} />
                  <pointLight position={[6, 8, 6]} intensity={2.2} color="#22d3ee" />
                  <pointLight position={[-6, 4, -5]} intensity={1.5} color="#a855f7" />
                  <gridHelper args={[20, 20, '#1e293b', '#0f172a']} />
                  <OrbitControls enableDamping dampingFactor={0.07} onStart={() => setCamPreset(null)} />
                  <CameraRig targetPos={camPreset ? CAMERA_PRESETS[camPreset] : null} />
                  <HoloCore alertLevel={blocks.filter((b) => b.severity === 'critical').length} reduced={reduced} />
                  <XrSessionHook onGl={(gl) => { glRef.current = gl; }} />
                  {blocks.map((b) => (
                    <SpatialBlockMesh key={b.id} block={b} selected={selected?.id === b.id} reduced={reduced} onSelect={selectBlock} />
                  ))}
                  <AttackEdgeLines edges={graphEdges} />
                  <AttackPulseParticles edges={graphEdges} reduced={reduced} />
                  {collabOn && peerList.map((p) => <PeerAvatar key={p.userId} peer={p} />)}
                </Canvas>
              </RenderBoundary>
            </div>
            <div style={{ position: 'absolute', left: 14, bottom: 12, fontSize: 11, color: '#94a3b8', fontFamily: 'ui-monospace, monospace', pointerEvents: 'none' }}>
              Click any 3D block to inspect · Voice: &quot;next block&quot;, &quot;run audit&quot;, &quot;toggle collaborate&quot;
            </div>
          </Card>

          <motion.div initial={false} animate={{ opacity: 1, y: 0 }} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Card style={{ marginTop: 0 }}>
              <h3 style={{ margin: '0 0 10px', fontSize: 13, letterSpacing: 2, color: '#22d3ee' }}>SPATIAL INSPECTOR</h3>
              {!selected ? (
                <Empty title="No spatial blocks yet" hint="Register devices at /devices or upload firmware at / to populate the 3D scene." />
              ) : (
                <>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6 }}>
                    <Badge tone={selected.severity === 'critical' ? 'rose' : selected.severity === 'high' ? 'amber' : 'cyan'}>
                      {selected.kind.toUpperCase()}
                    </Badge>
                    <span style={{ fontSize: 12, color: '#94a3b8' }}>{selected.subtitle}</span>
                  </div>
                  <div style={{ fontSize: 16, fontWeight: 700, color: '#f8fafc', marginBottom: 8 }}>{selected.label}</div>
                  <div style={{ display: 'flex', gap: 6, marginBottom: 10 }}>
                    <input
                      className="sf-input"
                      value={collabNote}
                      onChange={(e) => setCollabNote(e.target.value)}
                      placeholder="Pin spatial note for collaborators…"
                      style={{ fontSize: 12 }}
                    />
                  </div>
                  {selected.kind === 'device' && (
                    <button
                      type="button"
                      className="sf-btn sf-btn-accent"
                      disabled={auditBusy}
                      onClick={() => void runSelectedDeviceAudit()}
                      style={{ marginBottom: 10 }}
                    >
                      {auditBusy ? 'Auditing Endpoint…' : 'Run Endpoint Security Audit'}
                    </button>
                  )}
                  {auditOut && (
                    <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 10, padding: 10, marginTop: 6, fontSize: 12.5 }}>
                      <div>
                        Posture: <b style={{ color: '#22d3ee' }}>{auditOut.overallPosture.toUpperCase()}</b> (traffic risk {auditOut.trafficRiskScore}/100)
                      </div>
                      <ul style={{ margin: '6px 0 0', paddingLeft: 16 }}>
                        {auditOut.checks.map((c) => (
                          <li key={c.vector}>
                            <b>{c.vector}</b> [{c.status}]: {c.detail}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </>
              )}
            </Card>

            <Card style={{ marginTop: 0 }}>
              <h3 style={{ margin: '0 0 8px', fontSize: 13, letterSpacing: 2, color: '#a855f7' }}>SPATIAL NODES ({blocks.length})</h3>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 220, overflowY: 'auto' }}>
                {blocks.map((b) => (
                  <button
                    key={b.id}
                    type="button"
                    onClick={() => selectBlock(b)}
                    className={selected?.id === b.id ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                    style={{ textAlign: 'left', display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 12 }}
                  >
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 190 }}>{b.label}</span>
                    <span style={{ color: SEV_COLOR[b.severity], fontFamily: 'monospace', fontSize: 10 }}>{b.kind.toUpperCase()}</span>
                  </button>
                ))}
              </div>
            </Card>
          </motion.div>
        </div>
      )}
    </div>
  );
}
