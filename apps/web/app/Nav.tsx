'use client';
import { memo, startTransition, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { usePathname } from 'next/navigation';
import { API_URL, apiFetch, getMe, logoutEverywhere } from './lib/auth';
import { triggerHaptic } from './lib/xrControls';
import BrandLogo from './components/BrandLogo';
import HelpDrawer from './components/HelpDrawer';
import PerfHud from './components/PerfHud';
import MenuOverlay from './MenuOverlay';

type NavIconId =
  | 'forge'
  | 'dashboard'
  | 'intake'
  | 'telemetry'
  | 'devices'
  | 'lab'
  | 'emulator'
  | 'attacks'
  | 'audit'
  | 'radar'
  | 'reports'
  | 'ml'
  | 'defense'
  | 'copilot'
  | 'account';

type NavGroup = {
  section: string;
  items: { label: string; href: string; icon: NavIconId }[];
};

export const GROUPS: NavGroup[] = [
  {
    section: 'Command Center',
    items: [
      { label: 'Forge', href: '/', icon: 'forge' },
      { label: 'Dashboard', href: '/dashboard', icon: 'dashboard' },
      { label: 'Firmware Intake', href: '/intake', icon: 'intake' },
      { label: 'SIEM & Watchdog', href: '/telemetry', icon: 'telemetry' },
    ],
  },
  {
    section: 'Hardware & Twin',
    items: [
      { label: 'Devices', href: '/devices', icon: 'devices' },
      { label: 'Device Lab', href: '/lab', icon: 'lab' },
      { label: 'Emulator', href: '/emulator', icon: 'emulator' },
    ],
  },
  {
    section: 'Offense & Compliance',
    items: [
      { label: 'Attack Sim', href: '/attacks', icon: 'attacks' },
      { label: 'Playbooks & CLI', href: '/attacks/playbooks', icon: 'reports' },
      { label: 'Endpoint Audit', href: '/audit', icon: 'audit' },
      { label: 'CVE Radar', href: '/radar', icon: 'radar' },
      { label: 'Reports', href: '/reports', icon: 'reports' },
    ],
  },
  {
    section: 'Intelligence',
    items: [
      { label: 'ML Detector', href: '/ml', icon: 'ml' },
      { label: 'Defense Grid', href: '/defense', icon: 'defense' },
      { label: 'Copilot', href: '/copilot', icon: 'copilot' },
      { label: 'Account', href: '/account', icon: 'account' },
    ],
  },
];

const TOTAL_MODULES = GROUPS.reduce((sum, g) => sum + g.items.length, 0);

type MeSummary = { username: string; role: string } | null;

type OpsStatusSnapshot = {
  healthyNodes: number;
  totalNodes: number;
  scanScore: number | null;
  scanStatus: string | null;
};

const NavIcon = memo(function NavIcon({ id }: { id: NavIconId }) {
  const common = {
    width: 16,
    height: 16,
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.8,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    'aria-hidden': true as const,
  };
  switch (id) {
    case 'forge':
      return (
        <svg {...common}>
          <path d="M12 3l7 4v10l-7 4-7-4V7l7-4z" />
          <path d="M12 8v8M8.5 10l3.5 2 3.5-2" />
        </svg>
      );
    case 'dashboard':
      return (
        <svg {...common}>
          <rect x="3" y="3" width="7" height="9" rx="1.5" />
          <rect x="14" y="3" width="7" height="5" rx="1.5" />
          <rect x="14" y="12" width="7" height="9" rx="1.5" />
          <rect x="3" y="16" width="7" height="5" rx="1.5" />
        </svg>
      );
    case 'intake':
      return (
        <svg {...common}>
          <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
          <polyline points="17 8 12 3 7 8" />
          <line x1="12" y1="3" x2="12" y2="15" />
        </svg>
      );
    case 'telemetry':
      return (
        <svg {...common}>
          <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
        </svg>
      );
    case 'devices':
      return (
        <svg {...common}>
          <rect x="5" y="4" width="14" height="16" rx="2" />
          <line x1="9" y1="2" x2="9" y2="4" />
          <line x1="15" y1="2" x2="15" y2="4" />
          <circle cx="12" cy="12" r="2.5" />
        </svg>
      );
    case 'lab':
      return (
        <svg {...common}>
          <rect x="7" y="2" width="10" height="20" rx="2.5" />
          <line x1="11" y1="18" x2="13" y2="18" />
          <path d="M10 8l2 2 3-3" />
        </svg>
      );
    case 'emulator':
      return (
        <svg {...common}>
          <polyline points="4 17 10 11 4 5" />
          <line x1="12" y1="19" x2="20" y2="19" />
        </svg>
      );
    case 'attacks':
      return (
        <svg {...common}>
          <path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z" />
        </svg>
      );
    case 'audit':
      return (
        <svg {...common}>
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          <path d="M9 12l2 2 4-4" />
        </svg>
      );
    case 'radar':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9" />
          <circle cx="12" cy="12" r="4.5" />
          <path d="M12 12l6.3-6.3" />
        </svg>
      );
    case 'reports':
      return (
        <svg {...common}>
          <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
          <polyline points="14 2 14 8 20 8" />
          <line x1="8" y1="13" x2="16" y2="13" />
          <line x1="8" y1="17" x2="13" y2="17" />
        </svg>
      );
    case 'ml':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="3" />
          <path d="M12 2v4M12 18v4M4.9 4.9l2.8 2.8M16.3 16.3l2.8 2.8M2 12h4M18 12h4M4.9 19.1l2.8-2.8M16.3 7.7l2.8-2.8" />
        </svg>
      );
    case 'defense':
      return (
        <svg {...common}>
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          <circle cx="12" cy="11" r="2.5" />
        </svg>
      );
    case 'copilot':
      return (
        <svg {...common}>
          <path d="M12 3a6 6 0 0 0-6 6c0 4 3 6 3 9h6c0-3 3-5 3-9a6 6 0 0 0-6-6z" />
          <line x1="9" y1="21" x2="15" y2="21" />
        </svg>
      );
    case 'account':
      return (
        <svg {...common}>
          <circle cx="12" cy="8" r="4" />
          <path d="M4 20c0-3.5 3.6-6 8-6s8 2.5 8 6" />
        </svg>
      );
  }
});

const ApiDot = memo(function ApiDot({ compact = false }: { compact?: boolean }) {
  const [up, setUp] = useState<boolean | null>(null);
  useEffect(() => {
    let live = true;
    let inFlight = false;
    let timer = 0;

    const ping = async () => {
      if (!live || inFlight || document.visibilityState !== 'visible') return;
      inFlight = true;
      const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const abortTimer = ctrl ? window.setTimeout(() => ctrl.abort(), 4500) : 0;
      try {
        let r = await fetch('/api/proxy/health', ctrl ? { signal: ctrl.signal } : undefined);
        if (!r.ok && r.status === 404) {
          r = await fetch(`${API_URL}/health`, ctrl ? { signal: ctrl.signal } : undefined);
        }
        if (live) setUp(r.ok);
      } catch {
        if (live) setUp(false);
      } finally {
        inFlight = false;
        if (abortTimer) window.clearTimeout(abortTimer);
      }
    };

    // Only hold a timer while the tab is visible — hidden tabs cost zero wakeups.
    const startPolling = () => {
      if (timer) window.clearInterval(timer);
      timer = 0;
      if (document.visibilityState !== 'visible') return;
      void ping();
      timer = window.setInterval(ping, 20_000);
    };

    startPolling();
    const onVis = () => {
      if (document.visibilityState === 'visible') {
        startPolling();
      } else if (timer) {
        window.clearInterval(timer);
        timer = 0;
      }
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      live = false;
      if (timer) window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, []);

  const state = up === null ? 'checking' : up ? 'online' : 'offline';
  const label = up === null ? 'API Checking' : up ? 'API Online' : 'API Offline';
  return (
    <span
      className={`sf-api-pill sf-api-pill--${state}${compact ? ' sf-api-pill--compact' : ''}`}
      title={label}
    >
      <span className={`sf-api-dot${up ? ' live' : ''}`} aria-hidden="true" />
      {!compact && <span className="sf-api-label">{label}</span>}
      {compact && <span className="sf-sr-only">{label}</span>}
    </span>
  );
});

const Clock = memo(function Clock({ compact = false }: { compact?: boolean }) {
  const [label, setLabel] = useState('');
  const [title, setTitle] = useState('Local time');
  useEffect(() => {
    if (compact) return;
    const timeFmt = new Intl.DateTimeFormat(undefined, {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
    const zoneFmt = new Intl.DateTimeFormat(undefined, { timeZoneName: 'short' });
    const tzPart = zoneFmt.formatToParts(new Date()).find((p) => p.type === 'timeZoneName')?.value;
    const tz = (tzPart ?? zoneFmt.resolvedOptions().timeZone ?? 'LOCAL').replace(/^GMT\+5:30$/i, 'IST');
    let lastMinute = -1;
    let timer = 0;
    const tick = () => {
      window.clearTimeout(timer);
      timer = 0;
      if (document.visibilityState !== 'visible') return;
      const now = new Date();
      setLabel(`${timeFmt.format(now)} ${tz}`);
      const minuteKey = Math.floor(now.getTime() / 60_000);
      if (minuteKey !== lastMinute) {
        lastMinute = minuteKey;
        setTitle(now.toLocaleString());
      }
      // Wall-clock aligned self-scheduling tick: no drift, no wakeups while hidden/collapsed.
      timer = window.setTimeout(tick, 1000 - (now.getTime() % 1000) + 16);
    };
    const onVis = () => {
      window.clearTimeout(timer);
      timer = 0;
      if (document.visibilityState === 'visible') tick();
    };
    tick();
    document.addEventListener('visibilitychange', onVis);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [compact]);
  if (compact) return null;
  return (
    <span className="sf-clock" title={title}>
      {label || '--:--:-- LOCAL'}
    </span>
  );
});

/**
 * Live System Status pill polling `/v1/ops/*` strictly when `signedIn === true`
 * (confirmed via `getMe()`) AND `document.visibilityState === 'visible'`.
 */
const LiveOpsPill = memo(function LiveOpsPill({
  signedIn,
  compact = false,
}: {
  signedIn: boolean;
  compact?: boolean;
}) {
  const [ops, setOps] = useState<OpsStatusSnapshot | null>(null);

  useEffect(() => {
    if (!signedIn) {
      setOps(null);
      return;
    }
    let live = true;
    let inFlight = false;
    let timer = 0;

    const pollOps = async () => {
      if (!live || inFlight || document.visibilityState !== 'visible') return;
      inFlight = true;
      try {
        const [lbRes, scanRes] = await Promise.all([
          apiFetch('/v1/ops/load-balancer/status'),
          apiFetch('/v1/ops/self-scan/status'),
        ]);
        if (!live) return;
        let healthyNodes = 0;
        let totalNodes = 0;
        if (lbRes.ok) {
          const lb = (await lbRes.json()) as { nodes?: { status?: string }[] };
          const nodes = lb.nodes ?? [];
          totalNodes = nodes.length;
          healthyNodes = nodes.filter((n) => n.status === 'healthy').length;
        }
        let scanScore: number | null = null;
        let scanStatus: string | null = null;
        if (scanRes.ok) {
          const sc = (await scanRes.json()) as { lastScan?: { score?: number; status?: string } | null };
          scanScore = typeof sc.lastScan?.score === 'number' ? sc.lastScan.score : null;
          scanStatus = sc.lastScan?.status ?? null;
        }
        if (live && (totalNodes > 0 || scanStatus !== null)) {
          setOps({ healthyNodes, totalNodes, scanScore, scanStatus });
        }
      } catch {
        /* non-fatal status telemetry */
      } finally {
        inFlight = false;
      }
    };

    // Pause the 30s /v1/ops/* poll completely while hidden; resume instantly on return.
    const startPolling = () => {
      if (timer) window.clearInterval(timer);
      timer = 0;
      if (document.visibilityState !== 'visible') return;
      void pollOps();
      timer = window.setInterval(pollOps, 30_000);
    };

    startPolling();
    const onVis = () => {
      if (document.visibilityState === 'visible') {
        startPolling();
      } else if (timer) {
        window.clearInterval(timer);
        timer = 0;
      }
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      live = false;
      if (timer) window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [signedIn]);

  if (!signedIn || !ops) return null;

  const isWarn = ops.scanStatus === 'vulnerable' || (ops.totalNodes > 0 && ops.healthyNodes < ops.totalNodes);
  const lbValue = ops.totalNodes > 0 ? `${ops.healthyNodes}/${ops.totalNodes}` : 'Ready';
  const scanValue = ops.scanScore !== null ? `${ops.scanScore}%` : (ops.scanStatus ?? '24/7');
  const lbText = `LB ${lbValue}`;
  const scanText = `Scan ${scanValue}`;
  const score = ops.scanScore !== null ? Math.max(0, Math.min(100, ops.scanScore)) : null;
  const title = `Load balancer ${lbValue} · ${scanText} — open SIEM & Watchdog`;
  const ariaLabel = `System readiness: ${lbText}, ${scanText}`;

  if (compact) {
    return (
      <a
        href="/telemetry"
        className={`sf-live-ops-pill sf-live-ops-pill--mini${isWarn ? ' is-warn' : ''}`}
        title={title}
        aria-label={ariaLabel}
      >
        <span className="sf-live-ops-beacon" aria-hidden="true" />
      </a>
    );
  }

  return (
    <a
      href="/telemetry"
      className={`sf-live-ops-pill${isWarn ? ' is-warn' : ''}`}
      title={title}
      aria-label={ariaLabel}
    >
      <span className="sf-live-ops-row">
        <span className="sf-live-ops-beacon" aria-hidden="true" />
        <span className="sf-live-ops-metric">
          <span className="sf-live-ops-key">LB</span>
          <strong>{lbValue}</strong>
        </span>
        <span className="sf-live-ops-sep" aria-hidden="true" />
        <span className="sf-live-ops-metric">
          <span className="sf-live-ops-key">Scan</span>
          <strong>{scanValue}</strong>
        </span>
      </span>
      {score !== null && (
        <span className="sf-live-ops-meter" aria-hidden="true">
          <i style={{ width: `${score}%` }} />
        </span>
      )}
    </a>
  );
});

const OperatorStatus = memo(function OperatorStatus({
  me,
  onSignedOut,
  compact = false,
}: {
  me: MeSummary | undefined;
  onSignedOut: () => void;
  compact?: boolean;
}) {
  if (!me) return null;
  const badge = me.username.slice(0, 2).toUpperCase();
  const roleLabel = me.role.trim() || 'Operator';
  if (compact) {
    return (
      <a
        href="/account"
        className="sf-user-chip sf-user-chip-compact"
        title={`${me.username} · ${roleLabel}`}
        aria-label={`Account: ${me.username} (${roleLabel})`}
      >
        {badge}
      </a>
    );
  }
  return (
    <div className="sf-session-card">
      <a
        href="/account"
        className="sf-nav-avatar"
        title={`${me.username} · ${roleLabel}`}
        aria-label={`Account: ${me.username}`}
      >
        {badge}
      </a>
      <div className="sf-session-meta">
        <a href="/account" className="sf-user-chip" title={me.username}>
          {me.username}
        </a>
        <span className="sf-role-tag" title={`Workspace role: ${roleLabel}`}>{roleLabel}</span>
      </div>
      <button
        type="button"
        className="sf-signout-btn"
        aria-label="Sign out"
        title="Sign out"
        onClick={async () => {
          triggerHaptic('tap');
          await logoutEverywhere();
          onSignedOut();
          location.href = '/login';
        }}
      >
        <svg
          width="15"
          height="15"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.9"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
          <polyline points="16 17 21 12 16 7" />
          <line x1="21" y1="12" x2="9" y2="12" />
        </svg>
      </button>
    </div>
  );
});

export default function Nav() {
  const path = usePathname();
  const [scrolled, setScrolled] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [menu, setMenu] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [perfOpen, setPerfOpen] = useState(false);
  const [navFilter, setNavFilter] = useState('');
  const [collapsedSections, setCollapsedSections] = useState<Record<string, boolean>>({});
  const [me, setMe] = useState<MeSummary | undefined>(undefined);
  const linksRef = useRef<HTMLDivElement>(null);
  const filterRef = useRef<HTMLInputElement>(null);

  const signedIn = me !== null && me !== undefined;

  useEffect(() => {
    let live = true;
    const syncMe = async () => {
      const u = await getMe();
      if (live) {
        setMe(u ? { username: u.username, role: u.role } : null);
      }
    };
    void syncMe();
    const onVis = () => {
      if (document.visibilityState === 'visible') void syncMe();
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      live = false;
      document.removeEventListener('visibilitychange', onVis);
    };
  }, []);

  const q = navFilter.trim().toLowerCase();
  const visibleGroups = useMemo(
    () =>
      q
        ? GROUPS.map((g) => ({
            ...g,
            items: g.items.filter((i) => i.label.toLowerCase().includes(q) || g.section.toLowerCase().includes(q)),
          })).filter((g) => g.items.length > 0)
        : GROUPS,
    [q],
  );

  const activeItemLabel = useMemo(() => {
    for (const g of GROUPS) {
      const hit = g.items.find((i) => i.href === path);
      if (hit) return hit.label;
    }
    return 'Workspace';
  }, [path]);

  useEffect(() => {
    let last = window.scrollY > 8;
    if (last) setScrolled(true);
    const onScroll = () => {
      const next = window.scrollY > 8;
      if (next === last) return;
      last = next;
      setScrolled(next);
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    try {
      const saved = localStorage.getItem('sf_nav_collapsed') === '1';
      if (saved) {
        setCollapsed(true);
        document.documentElement.dataset.sfRail = 'collapsed';
      }
    } catch {
      /* storage unavailable */
    }
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      const inEditable = Boolean(
        t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable),
      );
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setMenu((v) => !v);
        return;
      }
      if (e.key === 'F1') {
        e.preventDefault();
        setHelpOpen((v) => !v);
        return;
      }
      if (inEditable) return;
      if (e.key === '?' || (e.shiftKey && e.key === '/')) {
        e.preventDefault();
        setHelpOpen((v) => !v);
        return;
      }
      if (e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
        if (filterRef.current) {
          e.preventDefault();
          filterRef.current.focus();
        }
      }
    };
    const onOpenHelp = () => setHelpOpen(true);
    window.addEventListener('keydown', onKey);
    window.addEventListener('sf:open-help', onOpenHelp);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('sf:open-help', onOpenHelp);
    };
  }, []);

  const toggleCollapse = useCallback(() => {
    setCollapsed((prev) => {
      const next = !prev;
      document.documentElement.dataset.sfRail = next ? 'collapsed' : 'expanded';
      try {
        localStorage.setItem('sf_nav_collapsed', next ? '1' : '0');
      } catch {
        /* ignore */
      }
      return next;
    });
  }, []);

  const toggleSection = useCallback((section: string) => {
    setCollapsedSections((prev) => ({ ...prev, [section]: !prev[section] }));
  }, []);

  const closePerf = useCallback(() => setPerfOpen(false), []);
  const closeHelp = useCallback(() => setHelpOpen(false), []);
  const closeMenu = useCallback(() => setMenu(false), []);
  const clearMe = useCallback(() => setMe(null), []);

  useEffect(() => {
    const el = linksRef.current;
    if (!el) return;
    let cachedLink: HTMLElement | null = null;
    let cachedRect: DOMRect | null = null;
    let pendingLink: HTMLElement | null = null;
    let px = 0;
    let py = 0;
    let raf = 0;
    const invalidate = () => {
      cachedLink = null;
      cachedRect = null;
    };
    const flush = () => {
      raf = 0;
      const link = pendingLink;
      pendingLink = null;
      if (!link) return;
      if (link !== cachedLink || !cachedRect) {
        cachedLink = link;
        cachedRect = link.getBoundingClientRect();
      }
      link.style.setProperty('--nx', `${px - cachedRect.left}px`);
      link.style.setProperty('--ny', `${py - cachedRect.top}px`);
    };
    const move = (e: PointerEvent) => {
      if (e.pointerType === 'touch') return;
      const link = (e.target as Element | null)?.closest?.('.sf-nav-link') as HTMLElement | null;
      if (!link) return;
      pendingLink = link;
      px = e.clientX;
      py = e.clientY;
      // Coalesce to at most one CSS-variable write pair per animation frame.
      if (!raf) raf = requestAnimationFrame(flush);
    };
    el.addEventListener('pointermove', move, { passive: true });
    el.addEventListener('scroll', invalidate, { passive: true });
    window.addEventListener('resize', invalidate, { passive: true });
    return () => {
      if (raf) cancelAnimationFrame(raf);
      el.removeEventListener('pointermove', move);
      el.removeEventListener('scroll', invalidate);
      window.removeEventListener('resize', invalidate);
    };
  }, []);

  return (
    <>
      <aside
        aria-label="Primary Workspace Navigation"
        className={`sf-nav sf-nav-upgraded${scrolled ? ' sf-nav-scrolled' : ''}${collapsed ? ' sf-nav-collapsed' : ''}`}
      >
        {/* Rail Header */}
        <div className="sf-nav-top">
          <a href="/" className="sf-brand" aria-label="SentinelForge home">
            <BrandLogo collapsed={collapsed} size={collapsed ? 28 : 34} />
          </a>
          <button
            type="button"
            className="sf-rail-toggle"
            onClick={toggleCollapse}
            aria-expanded={!collapsed}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
              {collapsed ? <polyline points="9 18 15 12 9 6" /> : <polyline points="15 18 9 12 15 6" />}
            </svg>
          </button>
        </div>

        {/* Inline Module Filter */}
        {!collapsed && (
          <div className="sf-nav-filter sf-nav-filter-pro">
            <svg className="sf-nav-filter-icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
              <circle cx="11" cy="11" r="8" />
              <line x1="21" y1="21" x2="16.65" y2="16.65" />
            </svg>
            <input
              ref={filterRef}
              type="search"
              aria-label="Filter navigation modules"
              placeholder="Filter modules…"
              value={navFilter}
              onChange={(e) => {
                const v = e.target.value;
                startTransition(() => setNavFilter(v));
              }}
              onKeyDown={(e) => {
                if (e.key === 'Escape') {
                  setNavFilter('');
                  e.currentTarget.blur();
                }
              }}
            />
            {navFilter ? (
              <button type="button" aria-label="Clear filter" onClick={() => setNavFilter('')}>
                ×
              </button>
            ) : (
              <kbd className="sf-nav-slash" aria-hidden>/</kbd>
            )}
          </div>
        )}

        {/* Mobile Compact Right Cluster */}
        <div className="sf-nav-mobile-cluster">
          <span className="sf-nav-mobile-route">{activeItemLabel}</span>
          <ApiDot compact />
          <button
            type="button"
            className="sf-dock-tool-btn sf-dock-tool-btn--compact"
            aria-label="Open interactive workspace help"
            aria-expanded={helpOpen}
            onClick={() => {
              triggerHaptic('tap');
              setHelpOpen(true);
            }}
          >
            ?
          </button>
          <button
            type="button"
            className="sf-burger"
            aria-label="Open menu"
            aria-expanded={menu}
            onClick={() => {
              triggerHaptic('select');
              setMenu(true);
            }}
          >
            <span className="sf-burger-icon" aria-hidden>
              <span />
              <span />
              <span />
            </span>
            MENU
          </button>
        </div>

        {/* Categorized Vertical Navigation */}
        <nav ref={linksRef} className="sf-nav-links" aria-label="Sidebar links">
          {visibleGroups.length === 0 ? (
            <div className="sf-nav-empty">
              <span>No matching modules</span>
              <button type="button" onClick={() => setNavFilter('')}>Reset</button>
            </div>
          ) : (
            visibleGroups.map((group) => {
              const containsActive = group.items.some((i) => i.href === path);
              const isSectionClosed = !q && !collapsed && !containsActive && Boolean(collapsedSections[group.section]);
              return (
                <div key={group.section} className="sf-nav-group">
                  {!collapsed && (
                    <button
                      type="button"
                      className="sf-nav-section sf-nav-section-btn"
                      onClick={() => toggleSection(group.section)}
                      aria-expanded={!isSectionClosed}
                    >
                      <span>{group.section}</span>
                      <span className="sf-nav-section-meta" aria-hidden>{isSectionClosed ? '+' : '−'}</span>
                    </button>
                  )}
                  {!isSectionClosed &&
                    group.items.map((item) => {
                      const active = path === item.href;
                      return (
                        <a
                          key={item.href}
                          href={item.href}
                          onClick={() => triggerHaptic('tap')}
                          aria-current={active ? 'page' : undefined}
                          title={collapsed ? item.label : undefined}
                          className={active ? 'sf-nav-link sf-nav-active' : 'sf-nav-link'}
                        >
                          {active && <span className="sf-nav-spine" aria-hidden />}
                          <span className="sf-nav-icon">
                            <NavIcon id={item.icon} />
                          </span>
                          {!collapsed && <span className="sf-nav-label">{item.label}</span>}
                        </a>
                      );
                    })}
                </div>
              );
            })
          )}
        </nav>

        {/* Bottom workspace dock: status readout, utility tools, audio/haptics, operator */}
        <div className="sf-nav-dock">
          <div className="sf-dock-status">
            <div className="sf-dock-status-row">
              <ApiDot compact={collapsed} />
              <Clock compact={collapsed} />
            </div>
            <LiveOpsPill signedIn={signedIn} compact={collapsed} />
          </div>

          {/* One shared segmented row for workspace tools (icon + clear text label) */}
          <div
            className={collapsed ? 'sf-dock-tools sf-dock-tools-clean compact' : 'sf-dock-tools sf-dock-tools-clean'}
            role="group"
            aria-label="Workspace tools"
          >
            <button
              type="button"
              className={`sf-dock-tool-btn${helpOpen ? ' active' : ''}`}
              aria-label="Open interactive workspace help"
              aria-expanded={helpOpen}
              title="Workspace Help (? or F1)"
              onClick={() => {
                triggerHaptic('select');
                setHelpOpen((v) => !v);
              }}
            >
              <svg className="sf-dock-tool-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <circle cx="12" cy="12" r="9" />
                <path d="M9.6 9.3a2.5 2.5 0 1 1 3.5 2.3c-.8.4-1.1.9-1.1 1.7" />
                <line x1="12" y1="16.6" x2="12.01" y2="16.6" />
              </svg>
              {!collapsed && <span className="sf-dock-tool-label">Help</span>}
            </button>
            <button
              type="button"
              className={`sf-dock-tool-btn${perfOpen ? ' active' : ''}`}
              aria-label="Toggle 120 FPS and Memory telemetry HUD"
              aria-expanded={perfOpen}
              title="Frame & Memory Telemetry"
              onClick={() => {
                triggerHaptic('tap');
                setPerfOpen((v) => !v);
              }}
            >
              <svg className="sf-dock-tool-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <polyline points="3 12 7 12 10 5 14 19 17 12 21 12" />
              </svg>
              {!collapsed && <span className="sf-dock-tool-label">Perf</span>}
            </button>
            <button
              type="button"
              className={`sf-dock-tool-btn${menu ? ' active' : ''}`}
              aria-label="Open workspace index"
              aria-expanded={menu}
              title={`All ${TOTAL_MODULES} workspace modules`}
              onClick={() => {
                triggerHaptic('select');
                setMenu(true);
              }}
            >
              <svg className="sf-dock-tool-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <rect x="3" y="3" width="7" height="7" rx="1.6" />
                <rect x="14" y="3" width="7" height="7" rx="1.6" />
                <rect x="3" y="14" width="7" height="7" rx="1.6" />
                <rect x="14" y="14" width="7" height="7" rx="1.6" />
              </svg>
              {!collapsed && <span className="sf-dock-tool-label">Index</span>}
            </button>
          </div>

          <button
            type="button"
            className="sf-dock-quiet-haptic"
            aria-label="AUDIO + HAPTIC ACTIVE"
            title="Audio and haptic feedback on — click to play a test cue"
            onClick={() => triggerHaptic('select')}
          >
            <span className="sf-dock-quiet-icon" aria-hidden="true">
              <span className="sf-eq">
                <i />
                <i />
                <i />
              </span>
            </span>
            {!collapsed && (
              <>
                <span className="sf-dock-quiet-label">Audio &amp; haptics</span>
                <span className="sf-dock-audio-state">On</span>
              </>
            )}
          </button>

          <OperatorStatus me={me} onSignedOut={clearMe} compact={collapsed} />
        </div>
      </aside>
      <PerfHud open={perfOpen} onClose={closePerf} />
      <HelpDrawer open={helpOpen} onClose={closeHelp} />
      <MenuOverlay open={menu} onClose={closeMenu} />
    </>
  );
}
