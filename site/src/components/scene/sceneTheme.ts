import type * as THREE_NS from 'three';

import type { NodeKind } from '../../data/architecture3d';
import { GLOW_TEXTURE_SIZE } from './sceneConfig';

export interface ScenePalette {
  bg: number;
  surface: number;
  strong: number;
  accent: number;
  accentHover: number;
  warn: number;
  border: number;
  muted: number;
  isDark: boolean;
}

function readCssColor(style: CSSStyleDeclaration, prop: string, fallback: string): string {
  const value = style.getPropertyValue(prop).trim();
  return value || fallback;
}

export function readScenePalette(THREE: typeof THREE_NS): ScenePalette {
  const root = document.documentElement;
  const style = getComputedStyle(root);
  const isDark = root.getAttribute('data-theme') !== 'light';

  const toHex = (val: string, fb: string) => {
    try {
      return new THREE.Color(val || fb).getHex();
    } catch {
      return new THREE.Color(fb).getHex();
    }
  };

  return {
    bg: toHex(readCssColor(style, '--surface-sunken', isDark ? '#050507' : '#f1f1f4'), isDark ? '#050507' : '#f1f1f4'),
    surface: toHex(
      readCssColor(style, '--surface-raised', isDark ? '#111114' : '#ffffff'),
      isDark ? '#111114' : '#ffffff',
    ),
    strong: toHex(readCssColor(style, '--text-strong', isDark ? '#fafafa' : '#18181b'), isDark ? '#fafafa' : '#18181b'),
    accent: toHex(
      readCssColor(style, '--accent-solid', isDark ? '#818cf8' : '#4f46e5'),
      isDark ? '#818cf8' : '#4f46e5',
    ),
    accentHover: toHex(
      readCssColor(style, '--accent-hover', isDark ? '#a5b4fc' : '#4338ca'),
      isDark ? '#a5b4fc' : '#4338ca',
    ),
    warn: toHex(readCssColor(style, '--warn-solid', '#d97706'), '#d97706'),
    border: toHex(
      readCssColor(style, '--border-control', isDark ? '#3f3f46' : '#c4c4cc'),
      isDark ? '#3f3f46' : '#c4c4cc',
    ),
    muted: toHex(readCssColor(style, '--text-muted', isDark ? '#a1a1aa' : '#52525b'), isDark ? '#a1a1aa' : '#52525b'),
    isDark,
  };
}

export function colorForNodeKind(kind: NodeKind, palette: ScenePalette): number {
  switch (kind) {
    case 'core':
    case 'slice':
    case 'integration':
      return palette.accent;
    case 'policy':
    case 'db':
      return palette.warn;
    default:
      return palette.border;
  }
}

export function observeThemeChange(onChange: () => void): () => void {
  const observer = new MutationObserver(onChange);
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  return () => observer.disconnect();
}

/**
 * Generates a soft radial optical glow sprite on an offscreen canvas.
 * Zero external requests, fully compatible with strict CSP (`img-src 'self' data:`).
 */
export function createGlowTexture(THREE: typeof THREE_NS): THREE_NS.CanvasTexture {
  const size = GLOW_TEXTURE_SIZE;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const grad = ctx.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
    grad.addColorStop(0, 'rgba(255, 255, 255, 1)');
    grad.addColorStop(0.22, 'rgba(255, 255, 255, 0.65)');
    grad.addColorStop(0.55, 'rgba(255, 255, 255, 0.16)');
    grad.addColorStop(1, 'rgba(255, 255, 255, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, size, size);
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.needsUpdate = true;
  return tex;
}
