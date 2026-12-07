'use client';
import { Component, type ErrorInfo, type ReactNode } from 'react';

type Props = {
  children: ReactNode;
  fallback?: ReactNode;
  label?: string;
};

type State = {
  hasError: boolean;
};

/**
 * Fault-isolation boundary for GPU/WebGL/3D stages so any driver fault,
 * shader compilation quirk, or third-party runtime exception degrades
 * cleanly instead of crashing the entire page.
 */
export default class RenderBoundary extends Component<Props, State> {
  state: State = { hasError: false };

  static getDerivedStateFromError(): State {
    return { hasError: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    if (process.env.NODE_ENV !== 'production') {
      console.warn(`[RenderBoundary:${this.props.label ?? 'stage'}] isolated render fault:`, error, info);
    }
  }

  render() {
    if (this.state.hasError) {
      return (
        this.props.fallback ?? (
          <div
            aria-hidden
            style={{
              position: 'absolute',
              inset: 0,
              background:
                'radial-gradient(ellipse 65% 50% at 55% 40%, rgba(34,211,238,0.14), transparent 70%), radial-gradient(ellipse 50% 45% at 25% 75%, rgba(168,85,247,0.12), transparent 72%), #020617',
            }}
          />
        )
      );
    }
    return this.props.children;
  }
}
