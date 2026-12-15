'use client';
import { useState } from 'react';
import { motion } from 'framer-motion';
import { Badge, glassGlow } from './ui';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';

export type ProcessBannerProps = {
  moduleTag: string;
  title: string;
  summary: string;
  steps: { label: string; detail: string }[];
  engines?: string[];
};

export default function ProcessBanner({ moduleTag, title, summary, steps, engines = [] }: ProcessBannerProps) {
  const [expanded, setExpanded] = useState(false);
  const reduced = useSafeReducedMotion();

  return (
    <motion.section
      initial={reduced ? false : { opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
      className="sf-glass sf-process-banner"
      onPointerMove={glassGlow}
      style={{
        borderRadius: 16,
        padding: '13px 16px',
        marginBottom: 16,
        borderColor: 'rgba(56, 189, 248, 0.22)',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
        <Badge tone="cyan">{moduleTag}</Badge>
        <strong style={{ color: '#f8fafc', fontSize: 13.5 }}>{title}</strong>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginLeft: 'auto', alignItems: 'center' }}>
          {engines.slice(0, 4).map((e) => (
            <Badge key={e} tone="violet">{e}</Badge>
          ))}
          <button
            type="button"
            className="sf-btn"
            aria-expanded={expanded}
            style={{ padding: '4px 10px', fontSize: 11 }}
            onClick={() => setExpanded((v) => !v)}
          >
            {expanded ? 'Hide Process Details −' : 'Process & Engine Pipeline +'}
          </button>
        </div>
      </div>
      <p style={{ margin: '7px 0 0', fontSize: 12.5, color: '#94a3b8', lineHeight: 1.55 }}>{summary}</p>
      {expanded && (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
            gap: 10,
            marginTop: 12,
            paddingTop: 10,
            borderTop: '1px solid rgba(148, 163, 184, 0.14)',
          }}
        >
          {steps.map((st, idx) => (
            <div key={st.label} className="sf-hw-card" style={{ padding: '9px 11px' }}>
              <div style={{ fontSize: 11, fontWeight: 700, color: '#67e8f9', fontFamily: 'monospace' }}>
                0{idx + 1}. {st.label}
              </div>
              <div style={{ fontSize: 11.5, color: '#cbd5e1', lineHeight: 1.45, marginTop: 3 }}>{st.detail}</div>
            </div>
          ))}
        </div>
      )}
    </motion.section>
  );
}
