'use client';
import dynamic from 'next/dynamic';
import { motion } from 'framer-motion';
import { GhostNum, MaskWords, Reveal, Tilt } from './motionKit';
import { glassGlow } from './components/ui';
import ArtPanel from './ArtPanel';
import CapabilityIndex from './CapabilityIndex';
import MarqueeBand from './MarqueeBand';
import BlenderUiElement from './components/BlenderUiElement';

const DeviceReel = dynamic(() => import('./DeviceReel'));
const Interactive3DModelStage = dynamic(() => import('./components/Interactive3DModelStage'));

// Below-the-fold showcase: aggregate threat ticker, capability index (Lusion-
// style rows), pipeline strip, consensus banner, CTA. All staged reveals;
// respects reduced motion via CSS.
const TRENDS = [
  ['BUFFER_OVERFLOW', '+12%', '#f43f5e'],
  ['HARDCODED_CREDS', '+8%', '#fb923c'],
  ['INSECURE_BOOT', '-4%', '#34d399'],
  ['EXPOSED_UART', '+6%', '#fb923c'],
  ['WEAK_CRYPTO', '-9%', '#34d399'],
  ['CMD_INJECTION', '+15%', '#f43f5e'],
  ['DEFAULT_PASSWORDS', '+3%', '#f59e0b'],
] as const;

const STAGES = ['Acquisition', 'Unpack', 'Static+Crypto', 'SBOM+Kernel', 'RoT check', 'Symbolic+Fuzz', 'Consensus', 'Report'];

const rise = {
  hidden: { opacity: 0, y: 28 },
  show: { opacity: 1, y: 0, transition: { duration: 0.7, ease: [0.22, 1, 0.36, 1] as const } },
};

export default function Showcase() {
  const ticker = [...TRENDS, ...TRENDS];
  return (
    <>
      {/* aggregate threat ticker */}
      <div className="sf-ticker" style={{ borderTop: '1px solid rgba(255,255,255,0.08)', borderBottom: '1px solid rgba(255,255,255,0.08)', background: 'rgba(2,6,23,0.7)', overflow: 'hidden', padding: '12px 0' }}>
        <div className="sf-ticker-track">
          {[0, 1].map((half) => (
            <span key={half} style={{ display: 'inline-flex' }}>
              {ticker.map(([name, delta, color], i) => (
                <span key={`${half}-${i}`} style={{ margin: '0 26px', fontSize: 13, letterSpacing: 2, color: '#94a3b8' }}>
                  {name} <b style={{ color }}>{delta}</b> <span style={{ color: '#334155' }}>· FLEET AGGREGATE</span>
                </span>
              ))}
            </span>
          ))}
        </div>
      </div>

      {/* round-17: velocity-reactive capability drift */}
      <MarqueeBand />

      <main style={{ maxWidth: 1100, margin: '0 auto', padding: '72px 32px 32px' }}>
        {/* capability index — Lusion-style numbered rows */}
        <motion.div initial={false} whileInView="show" viewport={{ once: true, margin: '-80px' }} transition={{ staggerChildren: 0.06 }} style={{ position: 'relative' }}>
          <GhostNum n="01" />
          <motion.p variants={rise} style={{ color: '#22d3ee', letterSpacing: 4.5, fontSize: 12, fontWeight: 600 }}>01 · ARCHITECTURE</motion.p>
          <MaskWords text="Deterministic verification across every layer." style={{ fontSize: 'clamp(28px, 4.4vw, 50px)', margin: '8px 0 10px', letterSpacing: -1.4 }} />
          <motion.p variants={rise} style={{ color: '#cbd5e1', maxWidth: 660, lineHeight: 1.65, marginBottom: 26 }}>
            Each module captures reproducible artifacts—from encrypted firmware intake and host PnP telemetry to QEMU crash snapshots and signed compliance dossiers. Select any row to open its workbench or manual CLI runbook.
          </motion.p>
          <CapabilityIndex />
        </motion.div>

        {/* cinematic 3D procedural band — 3D projected video loops, 4K native raster */}
        <Reveal>
          <div style={{ marginTop: 72, position: 'relative' }}>
            <GhostNum n="02" />
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16, flexWrap: 'wrap' }}>
              <div>
                <p style={{ color: '#22d3ee', letterSpacing: 4.5, fontSize: 12, fontWeight: 600 }}>02 · SPATIAL TELEMETRY</p>
                <MaskWords text="Hardware &amp; silicon surface maps." style={{ fontSize: 'clamp(26px, 3.8vw, 42px)', margin: '8px 0 10px', letterSpacing: -1 }} />
                <p style={{ color: '#cbd5e1', maxWidth: 680, lineHeight: 1.65 }}>
                  Procedural 3D canvas projections visualize PCB trace buses, isolated kernel boundaries, and attack-surface entropy horizons without blocking main-thread UI frames.
                </p>
              </div>
              <BlenderUiElement id="shield-beacon" size={88} />
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 16, marginTop: 26 }}>
              <Tilt max={6} className="sf-cinematic-3d">
                <ArtPanel variant="circuit" height={320}>
                  <div className="sf-caption-eyebrow">BUS &amp; SILICON TOPOLOGY</div>
                  <div className="sf-caption-title">SPI, UART &amp; JTAG Signal Rails</div>
                  <div className="sf-caption-sub">Maps hardware debug interfaces and flash buses targeted during attestation and binwalk carving.</div>
                </ArtPanel>
              </Tilt>
              <Tilt max={6} className="sf-cinematic-3d">
                <ArtPanel variant="holo" height={320}>
                  <div className="sf-caption-eyebrow">EXECUTION BOUNDARY</div>
                  <div className="sf-caption-title">Isolated Twin Core &amp; Memory Guard</div>
                  <div className="sf-caption-sub">Represents sandboxed QEMU memory segmentation across ARM, MIPS, and RISC-V images.</div>
                </ArtPanel>
              </Tilt>
              <Tilt max={6} className="sf-cinematic-3d">
                <ArtPanel variant="gridwave" height={320} kenburns={false}>
                  <div className="sf-caption-eyebrow">ENTROPY HORIZON</div>
                  <div className="sf-caption-title">Packed Section &amp; Key Density Field</div>
                  <div className="sf-caption-sub">Continuous Shannon entropy surface highlighting compressed blobs and obfuscated payloads.</div>
                </ArtPanel>
              </Tilt>
            </div>
          </div>
        </Reveal>

        {/* field reel — autonomous 3D video-model auto-tour + looping 4K reel */}
        <Reveal>
          <div style={{ marginTop: 72, position: 'relative' }}>
            <GhostNum n="03" />
            <p style={{ color: '#22d3ee', letterSpacing: 4.5, fontSize: 12, fontWeight: 600 }}>03 · HARDWARE BENCH TOUR</p>
            <MaskWords text="Hardware bench &amp; RF probe rigs." style={{ fontSize: 'clamp(26px, 3.8vw, 42px)', margin: '8px 0 10px', letterSpacing: -1 }} />
            <p style={{ color: '#cbd5e1', maxWidth: 700, lineHeight: 1.65 }}>
              Interactive hardware tour covering embedded gateway PCBs, boot-ROM extraction dies, SDR wireless harnesses, and FIDO2/UEFI verification benches.
            </p>
            <div style={{ marginTop: 22 }}>
              <Interactive3DModelStage />
            </div>
            <div style={{ marginTop: 20 }}>
              <DeviceReel />
            </div>
          </div>
        </Reveal>

        {/* pipeline strip */}
        <motion.div initial={false} whileInView="show" viewport={{ once: true, margin: '-80px' }} style={{ marginTop: 72, position: 'relative' }}>
          <GhostNum n="04" />
          <motion.p variants={rise} style={{ color: '#a855f7', letterSpacing: 5, fontSize: 12 }}>04 · ALWAYS ON</motion.p>
          <MaskWords text="From image to ranked chains." style={{ fontSize: 'clamp(28px, 4vw, 44px)', margin: '8px 0 26px', letterSpacing: -1 }} />
          <motion.div variants={rise} style={{ position: 'relative', display: 'flex', gap: 8, overflowX: 'auto', padding: '18px 4px 22px' }}>
            <div className="sf-pipe-dot" />
            {STAGES.map((s, i) => (
              <div key={s} className="sf-glass sf-card-hover" onPointerMove={glassGlow} style={{ flex: '1 0 auto', borderRadius: 12, padding: '12px 16px', fontSize: 13, textAlign: 'center', minWidth: 100 }}>
                <span style={{ color: '#22d3ee', fontFamily: 'monospace', marginRight: 8 }}>{String(i + 1).padStart(2, '0')}</span>
                <span style={{ color: '#e2e8f0' }}>{s}</span>
              </div>
            ))}
          </motion.div>
        </motion.div>

        {/* consensus banner */}
        <motion.div
          initial={false}
          whileInView="show"
          viewport={{ once: true, margin: '-80px' }}
          variants={rise}
          className="sf-glass"
          onPointerMove={glassGlow}
          style={{ marginTop: 56, borderRadius: 20, padding: 28, display: 'flex', gap: 20, alignItems: 'center', flexWrap: 'wrap' }}
        >
          <div style={{ flex: '1 1 280px' }}>
            <div style={{ fontSize: 20, fontWeight: 800 }}>Multi-engine corroboration cuts false positives before triage.</div>
            <p style={{ color: '#cbd5e1', fontSize: 14, lineHeight: 1.65, margin: '8px 0 0' }}>
              A finding is <b style={{ color: '#6ee7b7' }}>Confirmed</b> only when independent static, symbolic, or twin engines corroborate it. Single-signal heuristics remain in triage with full process trace evidence and manual CLI commands attached.
            </p>
            <div style={{ marginTop: 14 }}>
              <a href="/attacks/playbooks" className="sf-btn sf-btn-accent">Open Playbooks &amp; Manual CLI →</a>
            </div>
          </div>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            {([['Confirmed', '#6ee7b7'], ['Likely', '#fcd34d'], ['Unconfirmed', '#94a3b8']] as const).map(([label, color]) => (
              <span key={label} style={{ border: `1px solid ${color}55`, background: `${color}14`, color, borderRadius: 999, padding: '8px 16px', fontSize: 13, fontWeight: 700 }}>
                {label}
              </span>
            ))}
          </div>
        </motion.div>

        {/* CTA */}
        <motion.div initial={false} whileInView="show" viewport={{ once: true }} variants={rise} style={{ textAlign: 'center', margin: '72px 0 40px' }}>
          <div className="sf-gradient-text" style={{ fontSize: 'clamp(26px, 3.6vw, 40px)', fontWeight: 800, letterSpacing: -1 }}>
            Launch a verification workbench.
          </div>
          <div style={{ display: 'flex', gap: 14, justifyContent: 'center', marginTop: 22, flexWrap: 'wrap' }}>
            <a className="sf-btn-primary" href="/intake">Ingest firmware</a>
            <a className="sf-btn-ghost" href="/emulator">Boot a twin</a>
            <a className="sf-btn-ghost" href="/lab">Open device lab</a>
            <a className="sf-btn-ghost" href="/copilot">Ask the Copilot</a>
          </div>
        </motion.div>
      </main>
    </>
  );
}
