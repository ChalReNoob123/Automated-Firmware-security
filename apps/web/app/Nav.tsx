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
  | 'copilot'
  | 'account';

type NavGroup = {
  section: string;
  items: { label: string; href: string; icon: NavIconId; badge?: string }[];
};

export const GROUPS: NavGroup[] = [
  {
    section: 'Command Center',
    items: [
      { label: 'Forge', href: '/', icon: 'forge' },
      { label: 'Dashboard', href: '/dashboard', icon: 'dashboard' },
      { label: 'Firmware Intake', href: '/intake', icon: 'intake' },
      { label: 'SIEM & Watchdog', href: '/telemetry', icon: 'telemetry', badge: 'Live' },
    ],
  },
  {
    section: 'Hardware & Twin',
    items: [
      { label: 'Devices', href: '/devices', icon: 'devices', badge: 'USB+RF' },
      { label: 'Device Lab', href: '/lab', icon: 'lab', badge: '0-Day' },
      { label: 'Emulator', href: '/emulator', icon: 'emulator' },
    ],
  },
  {
    section: 'Offense & Compliance',
    items: [
      { label: 'Attack Sim', href: '/attacks', icon: 'attacks' },
      { label: 'Endpoint Audit', href: '/audit', icon: 'audit' },
      { label: 'CVE Radar', href: '/radar', icon: 'radar' },
      { label: 'Reports', href: '/reports', icon: 'reports' },
    ],
  },
  {
    section: 'Intelligence',
    items: [
      { label: 'Copilot', href: '/copilot', icon: 'copilot', badge: 'AI' },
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
    const ping = async () => {
      if (document.visibilityState !== 'visible') return;
      const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const timer = ctrl ? window.setTimeout(() => ctrl.abort(), 4500) : 0;
      try {
        let r = await fetch('/api/proxy/health', ctrl ? { signal: ctrl.signal } : undefined);
        if (!r.ok && r.status === 404) {
          r = await fetch(`${API_URL}/health`, ctrl ? { signal: ctrl.signal } : undefined);
        }
        if (live) setUp(r.ok);
      } catch {
        if (live) setUp(false);
      } finally {
        if (timer) window.clearTimeout(timer);
      }
    };
    void ping();
    const t = setInterval(ping, 20000);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, []);
  const color = up === null ? '#64748b' : up ? '#34d399' : '#f43f5e';
  const label = up === null ? 'API Checking' : up ? 'API Online' : 'API Offline';
  return (
    <span className="sf-api-pill" title={label}>
      <span
        className={`sf-api-dot${up ? ' live' : ''}`}
        style={{ width: 7, height: 7, borderRadius: '50%', background: color, boxShadow: `0 0 8px ${color}`, flexShrink: 0 }}
      />
      {!compact && <span style={{ color: up === false ? '#fda4af' : '#cbd5e1' }}>{label}</span>}
    </span>
  );
});

const Clock = memo(function Clock({ compact = false }: { compact?: boolean }) {
  const [label, setLabel] = useState('');
  const [title, setTitle] = useState('Local time');
  useEffect(() => {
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
    const fmt = () => {
      if (document.visibilityState !== 'visible') return;
      const now = new Date();
      setLabel(`${timeFmt.format(now)} ${tz}`);
      const minuteKey = Math.floor(now.getTime() / 60_000);
      if (minuteKey !== lastMinute) {
        lastMinute = minuteKey;
        setTitle(now.toLocaleString());
      }
    };
    fmt();
    const iv = setInterval(fmt, 1000);
    return () => clearInterval(iv);
  }, []);
  if (compact) return null;
  return (
    <span className="sf-clock" title={title} suppressHydrationWarning>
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

    const pollOps = async () => {
      if (!live || document.visibilityState !== 'visible') return;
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
      }
    };

    void pollOps();
    const iv = window.setInterval(pollOps, 30_000);
    const onVis = () => {
      if (document.visibilityState === 'visible') void pollOps();
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      live = false;
      window.clearInterval(iv);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [signedIn]);

  if (!signedIn || compact || !ops) return null;

  const isWarn = ops.scanStatus === 'vulnerable' || (ops.totalNodes > 0 && ops.healthyNodes < ops.totalNodes);
  const dotColor = isWarn ? '#fbbf24' : '#34d399';
  const lbText = ops.totalNodes > 0 ? `LB ${ops.healthyNodes}/${ops.totalNodes}` : 'LB READY';
  const scanText = ops.scanScore !== null ? `SCAN ${ops.scanScore}%` : ops.scanStatus?.toUpperCase() ?? '24/7 ON';

  return (
    <a
      href="/telemetry"
      className="sf-live-ops-pill"
      title="Load Balancer & 24/7 Self-Scanner status — open SIEM & Watchdog"
      aria-label={`System readiness: ${lbText}, ${scanText}`}
    >
      <span
        style={{
          width: 6,
          height: 6,
          borderRadius: '50%',
          background: dotColor,
          boxShadow: `0 0 8px ${dotColor}`,
          flexShrink: 0,
        }}
        aria-hidden="true"
      />
      <span>{lbText}</span>
      <span aria-hidden="true" style={{ opacity: 0.45 }}>·</span>
      <span style={{ color: isWarn ? '#fde68a' : '#6ee7b7' }}>{scanText}</span>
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
  if (compact) {
    return (
      <a href="/account" className="sf-user-chip sf-user-chip-compact" title={`${me.username} (${me.role})`}>
        {me.username.slice(0, 2).toUpperCase()}
      </a>
    );
  }
  return (
    <div className="sf-session-card">
      <a href="/account" className="sf-nav-avatar" title={`${me.username} (${me.role})`}>
        {me.username.slice(0, 2).toUpperCase()}
      </a>
      <div className="sf-session-meta">
        <a href="/account" className="sf-user-chip" title={me.username} style={{ textDecoration: 'none' }}>
          {me.username}
        </a>
        <span className="sf-role-tag">{me.role.toUpperCase()}</span>
      </div>
      <button
        type="button"
        className="sf-signout-btn"
        onClick={async () => {
          triggerHaptic('tap');
          await logoutEverywhere();
          onSignedOut();
          location.href = '/login';
        }}
      >
        Sign out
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
    const onScroll = () => setScrolled(window.scrollY > 8);
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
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
      window.removeEventListener('scroll', onScroll);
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

  useEffect(() => {
    const el = linksRef.current;
    if (!el) return;
    let cachedLink: HTMLElement | null = null;
    let cachedRect: DOMRect | null = null;
    const invalidate = () => {
      cachedLink = null;
      cachedRect = null;
    };
    const move = (e: PointerEvent) => {
      const link = (e.target as Element | null)?.closest?.('.sf-nav-link') as HTMLElement | null;
      if (!link) return;
      if (link !== cachedLink || !cachedRect) {
        cachedLink = link;
        cachedRect = link.getBoundingClientRect();
      }
      link.style.setProperty('--nx', `${e.clientX - cachedRect.left}px`);
      link.style.setProperty('--ny', `${e.clientY - cachedRect.top}px`);
    };
    el.addEventListener('pointermove', move, { passive: true });
    el.addEventListener('scroll', invalidate, { passive: true });
    window.addEventListener('resize', invalidate, { passive: true });
    return () => {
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
            <BrandLogo collapsed={collapsed} size={collapsed ? 30 : 36} />
          </a>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            {!collapsed && (
              <span className="sf-nav-module-badge" title={`${TOTAL_MODULES} active workspace modules`}>
                {TOTAL_MODULES}
              </span>
            )}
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
                      <span className="sf-nav-section-meta">
                        <span className="sf-nav-count">{group.items.length}</span>
                        <span aria-hidden>{isSectionClosed ? '+' : '−'}</span>
                      </span>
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
                          {!collapsed && item.badge && (
                            <span className={`sf-nav-pill${item.badge === 'Live' ? ' sf-nav-pill-live' : ''}`}>{item.badge}</span>
                          )}
                        </a>
                      );
                    })}
                </div>
              );
            })
          )}
        </nav>

        {/* Bottom Telemetry Dock */}
        <div className="sf-nav-dock">
          <div className={collapsed ? 'sf-dock-telemetry-split compact' : 'sf-dock-telemetry-split'}>
            <ApiDot compact={collapsed} />
            <Clock compact={collapsed} />
          </div>

          <LiveOpsPill signedIn={signedIn} compact={collapsed} />

          {/* Interactive Help (?) & 120 FPS Perf HUD toggles */}
          <div className={collapsed ? 'sf-dock-tools compact' : 'sf-dock-tools'}>
            <button
              type="button"
              className={`sf-dock-tool-btn${helpOpen ? ' active' : ''}`}
              aria-label="Open interactive workspace help"
              aria-expanded={helpOpen}
              title="Interactive Workspace Help (? or F1)"
              onClick={() => {
                triggerHaptic('select');
                setHelpOpen((v) => !v);
              }}
            >
              <span aria-hidden="true" style={{ fontWeight: 800, color: '#67e8f9' }}>?</span>
              {!collapsed && <span>Help</span>}
              {!collapsed && <kbd className="sf-dock-kbd">?</kbd>}
            </button>
            <button
              type="button"
              className={`sf-dock-tool-btn${perfOpen ? ' active' : ''}`}
              aria-label="Toggle 120 FPS and Memory telemetry HUD"
              aria-expanded={perfOpen}
              title="120 FPS & Cache Memory Telemetry HUD"
              onClick={() => {
                triggerHaptic('tap');
                setPerfOpen((v) => !v);
              }}
            >
              <span className="sf-dock-perf-dot" aria-hidden="true" />
              {!collapsed && <span>120 FPS · MEM</span>}
            </button>
          </div>

          {!collapsed && (
            <button
              type="button"
              className="sf-dock-audio-bar"
              aria-label="AUDIO + HAPTIC ACTIVE"
              title="Audio and tactile haptic feedback enabled — tap to test impulse"
              onClick={() => triggerHaptic('select')}
            >
              <span className="sf-dock-audio-left">
                <span className="sf-eq" aria-hidden>
                  <i />
                  <i />
                  <i />
                  <i />
                </span>
                <span>Audio &amp; Haptics</span>
              </span>
              <span className="sf-dock-audio-state">Active</span>
            </button>
          )}
          {!collapsed && <div className="sf-dock-divider" aria-hidden="true" />}
          {!collapsed && (
            <button
              type="button"
              className="sf-dock-index-btn"
              aria-label="Open workspace index"
              aria-expanded={menu}
              onClick={() => {
                triggerHaptic('select');
                setMenu(true);
              }}
            >
              <span className="sf-dock-index-left">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
                  <rect x="3" y="3" width="7" height="7" rx="1.5" />
                  <rect x="14" y="3" width="7" height="7" rx="1.5" />
                  <rect x="3" y="14" width="7" height="7" rx="1.5" />
                  <rect x="14" y="14" width="7" height="7" rx="1.5" />
                </svg>
                <span>Workspace Index</span>
              </span>
              <span className="sf-dock-index-badge">{TOTAL_MODULES} →</span>
            </button>
          )}
          <OperatorStatus me={me} onSignedOut={() => setMe(null)} compact={collapsed} />
        </div>
      </aside>
      <PerfHud open={perfOpen} onClose={closePerf} />
      <HelpDrawer open={helpOpen} onClose={closeHelp} />
      <MenuOverlay open={menu} onClose={closeMenu} />
    </>
  );
}
