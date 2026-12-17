'use client';
import { useId, useState } from 'react';
import { motion } from 'framer-motion';
import { Badge, glassGlow } from './ui';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';

export type ProcessBannerProps = {
  moduleTag: string;
  title: string;
  summary: string;
  steps: { label: string; detail: string }[];
  engines?: string[];
  inputsLabel?: string;
  outputsLabel?: string;
};

export default function ProcessBanner({
  moduleTag,
  title,
  summary,
  steps,
  engines = [],
  inputsLabel,
  outputsLabel,
}: ProcessBannerProps) {
  const [expanded, setExpanded] = useState(false);
  const reduced = useSafeReducedMotion();
  const detailsId = useId();

  return (
    <motion.section
      initial={reduced ? false : { opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
      className="sf-glass sf-process-banner"
      onPointerMove={glassGlow}
      aria-label={`${moduleTag} process overview`}
      style={{
        borderRadius: 16,
        padding: '16px 20px',
        marginBottom: 18,
        borderColor: 'rgba(56, 189, 248, 0.24)',
      }}
    >
      <div className="sf-process-head">
        <div className="sf-process-head-left">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <Badge tone="cyan">{moduleTag}</Badge>
            <span className="sf-process-stage-count">{steps.length}-STAGE WORKFLOW</span>
          </div>
          <h2 className="sf-process-title">{title}</h2>
        </div>
        <button
          type="button"
          className="sf-btn sf-process-toggle"
          aria-expanded={expanded}
          aria-controls={detailsId}
          onClick={() => setExpanded((v) => !v)}
        >
          {expanded ? 'Hide Process Details −' : 'Process & Engine Pipeline +'}
        </button>
      </div>

      <p className="sf-process-summary">{summary}</p>

      {engines.length > 0 && (
        <div className="sf-process-engines" aria-label="Active analysis engines">
          <span className="sf-process-engines-label">ENGINES</span>
          {engines.slice(0, 4).map((e) => (
            <Badge key={e} tone="violet">{e}</Badge>
          ))}
        </div>
      )}

      {(inputsLabel || outputsLabel) && (
        <div className="sf-process-io">
          {inputsLabel && (
            <div className="sf-process-io-chip">
              <span className="sf-process-io-key" style={{ color: '#67e8f9' }}>INPUTS</span>
              <span>{inputsLabel}</span>
            </div>
          )}
          {outputsLabel && (
            <div className="sf-process-io-chip">
              <span className="sf-process-io-key" style={{ color: '#d8b4fe' }}>OUTPUTS</span>
              <span>{outputsLabel}</span>
            </div>
          )}
        </div>
      )}

      {expanded && (
        <div
          id={detailsId}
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
                {String(idx + 1).padStart(2, '0')}. {st.label}
              </div>
              <div style={{ fontSize: 11.5, color: '#cbd5e1', lineHeight: 1.45, marginTop: 3 }}>{st.detail}</div>
            </div>
          ))}
        </div>
      )}
    </motion.section>
  );
}
