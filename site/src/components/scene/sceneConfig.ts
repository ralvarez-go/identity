/**
 * Shared numeric constants for the Three.js hero lattice and architecture explorer.
 * Keeping geometry, lighting, opacity, and animation rates here avoids magic numbers
 * inside WebGL setup and render loops.
 */

export const MAX_PIXEL_RATIO = 2;
export const MAX_FRAME_DT = 0.05;
export const GLOW_TEXTURE_SIZE = 128;
export const POINTER_DRAG_THRESHOLD_PX = 6;

export const BRACKET_DEFAULTS = {
  arm: 0.48,
  thick: 0.16,
  depth: 0.18,
  bevelThickness: 0.015,
  bevelSize: 0.012,
  bevelSegments: 2,
  offset: 0.86,
} as const;

export const HERO_BRACKET_CONFIG = {
  arm: 0.72,
  thick: 0.18,
  depth: 0.22,
  bevelThickness: 0.018,
  bevelSize: 0.015,
  bevelSegments: 2,
  offset: 1.62,
} as const;

export const BRACKET_CORNER_TRANSFORMS: ReadonlyArray<{ x: number; z: number; rotY: number }> = [
  { x: -1, z: -1, rotY: 0 },
  { x: 1, z: -1, rotY: -Math.PI / 2 },
  { x: 1, z: 1, rotY: Math.PI },
  { x: -1, z: 1, rotY: Math.PI / 2 },
];

export const HERO_SCENE_CONFIG = {
  fov: 38,
  near: 0.1,
  far: 60,
  cameraPos: [0, 1.35, 7.6] as const,
  lightIntensity: {
    dark: { ambient: 0.45, key: 1.5, fill: 1.35, rim: 1.65 },
    light: { ambient: 0.9, key: 1.15, fill: 0.6, rim: 0.55 },
  },
  halo: {
    baseScale: 4.65,
    pulseAmp: 0.32,
    pulseSpeed: 1.4,
    darkOpacity: 0.55,
    lightOpacity: 0.24,
  },
  crystal: {
    outerRadius: 1.08,
    innerRadius: 0.48,
    cageRadius: 1.42,
    darkOpacity: 0.58,
    lightOpacity: 0.44,
    darkEmissive: 0.42,
    lightEmissive: 0.16,
    innerDarkEmissive: 1.25,
    innerLightEmissive: 0.45,
    cageDarkOpacity: 0.26,
    cageLightOpacity: 0.22,
  },
  rings: {
    primaryRadius: 2.25,
    primaryTube: 0.014,
    primaryTickCount: 48,
    primaryTickMajorEvery: 6,
    secondaryRadius: 2.75,
    secondaryTube: 0.01,
    warnRadius: 1.78,
    warnTube: 0.011,
    warnRotation: [Math.PI * 0.44, 0.34, -0.18] as const,
  },
  satellites: {
    boxSize: 0.24,
    beadRadius: 0.055,
    orbitRadius: 2.25,
    yOffset: 0.22,
    zSquash: 0.88,
    orbitSpeed: 0.24,
    baseFlowSpeed: 0.55,
    flowSpeedStep: 0.14,
    phaseStep: 0.27,
    labelYOffset: 0.24,
    minDepthOpacity: 0.45,
    depthRange: 5.2,
    depthBias: 2.6,
  },
  particles: {
    count: 120,
    baseRadius: 2.6,
    radiusMod: 19,
    radiusStep: 0.09,
    ySquash: 0.78,
    darkSize: 0.1,
    lightSize: 0.085,
    darkOpacity: 0.55,
    lightOpacity: 0.35,
  },
  parallax: {
    lerp: 0.06,
    rotY: 0.28,
    rotX: 0.18,
  },
} as const;

export const ARCH_SCENE_CONFIG = {
  fov: 39,
  near: 0.1,
  far: 90,
  fogDensity: 0.036,
  dampingFactor: 0.065,
  minDistance: 4.2,
  maxDistance: 18,
  maxPolarAngle: Math.PI * 0.48,
  minPolarAngle: 0.25,
  datumY: {
    domains: -2.95,
    other: -2.25,
  },
  gridSize: 18,
  gridDivisions: 18,
  ringWidth: 0.022,
  ringSegments: 96,
  lightIntensity: {
    dark: { ambient: 0.5, key: 1.3, rim: 1.25, fill: 0.65 },
    light: { ambient: 0.92, key: 1.0, rim: 0.5, fill: 0.35 },
  },
  dust: {
    count: 72,
    goldenAngle: 2.39996,
    baseRadius: 4.6,
    radiusMod: 17,
    radiusStep: 0.28,
    darkSize: 0.095,
    lightSize: 0.075,
    darkOpacity: 0.32,
    lightOpacity: 0.2,
  },
  edge: {
    tubeSegments: 24,
    tubeRadialSegments: 6,
    mutedRadius: 0.014,
    accentRadius: 0.02,
    pulseRadius: 0.068,
    pulseHaloScale: 0.52,
    baseSpeed: 0.26,
    speedStep: 0.055,
    offsetStep: 0.19,
  },
  flow: {
    stepDurationSec: 1.65,
    orbRadius: 0.135,
    orbHaloScale: 1.25,
    curveLiftY: 0.48,
    standoffY: 0.56,
  },
  labelOpacity: {
    focus: '1',
    neighbor: '0.88',
    adaptersIdle: '0.52',
    defaultIdle: '0.68',
  },
  nodeMotion: {
    emissiveLerp: 0.14,
    opacityLerp: 0.14,
    haloLerp: 0.12,
    yLerp: 0.16,
    hoverLift: 0.11,
    selectedLift: 0.06,
    bobAmp: 0.035,
    bobSpeed: 1.15,
    coreSpin: 0.52,
    coreBobAmp: 0.065,
    coreBobSpeed: 1.4,
  },
} as const;
