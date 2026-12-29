import type * as THREE_NS from 'three';

import type { NodeKind } from '../../data/architecture3d';

export interface ScenePalette {
  bg: number;
  surface: number;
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
    bg: toHex(readCssColor(style, '--surface-sunken', isDark ? '#070b0f' : '#eaeef1'), isDark ? '#070b0f' : '#eaeef1'),
    surface: toHex(
      readCssColor(style, '--surface-raised', isDark ? '#101820' : '#ffffff'),
      isDark ? '#101820' : '#ffffff',
    ),
    accent: toHex(
      readCssColor(style, '--accent-solid', isDark ? '#43d3c8' : '#0b6b6b'),
      isDark ? '#43d3c8' : '#0b6b6b',
    ),
    accentHover: toHex(
      readCssColor(style, '--accent-hover', isDark ? '#6ae1d7' : '#085454'),
      isDark ? '#6ae1d7' : '#085454',
    ),
    warn: toHex(readCssColor(style, '--warn-solid', '#d97706'), '#d97706'),
    border: toHex(
      readCssColor(style, '--border-control', isDark ? '#35495c' : '#aebbc6'),
      isDark ? '#35495c' : '#aebbc6',
    ),
    muted: toHex(readCssColor(style, '--text-muted', isDark ? '#9aa9b8' : '#475569'), isDark ? '#9aa9b8' : '#475569'),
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
