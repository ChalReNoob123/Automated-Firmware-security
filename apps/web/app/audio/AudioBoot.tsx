'use client';
import { useEffect } from 'react';
import { armFromPreference } from './sfx';

/**
 * Automatically arms SentinelForge's Web Audio soundscape on the first user
 * interaction across every page (no manual mute/toggle chrome needed).
 */
export default function AudioBoot() {
  useEffect(() => {
    armFromPreference();
  }, []);
  return null;
}
