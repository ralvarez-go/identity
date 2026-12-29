import type * as THREE_NS from 'three';

import type { NodeKind, SceneNode } from '../../data/architecture3d';
import { BRACKET_CORNER_TRANSFORMS, BRACKET_DEFAULTS } from './sceneConfig';
import { colorForNodeKind, type ScenePalette } from './sceneTheme';

export interface SceneNodeEntry {
  id: string;
  kind: NodeKind;
  group: THREE_NS.Group;
  bodyMat: THREE_NS.MeshStandardMaterial;
  edgeMat: THREE_NS.LineBasicMaterial;
  bracketMat?: THREE_NS.MeshStandardMaterial;
  capMat?: THREE_NS.MeshBasicMaterial;
  dropLineMat?: THREE_NS.LineBasicMaterial;
  halo?: THREE_NS.Sprite;
  innerGroup?: THREE_NS.Group;
  coreSphere?: THREE_NS.Mesh;
  baseY: number;
}

export interface BracketSpec {
  arm: number;
  thick: number;
  depth: number;
  bevelThickness: number;
  bevelSize: number;
  bevelSegments: number;
  offset: number;
}

export function acquireWebGLContext(canvas: HTMLCanvasElement, alpha: boolean): RenderingContext | null {
  return (
    canvas.getContext('webgl2', { antialias: true, alpha }) ?? canvas.getContext('webgl', { antialias: true, alpha })
  );
}

export function glowBlending(THREE: typeof THREE_NS, isDark: boolean): THREE_NS.Blending {
  return isDark ? THREE.AdditiveBlending : THREE.NormalBlending;
}

export function createGlowSprite(
  THREE: typeof THREE_NS,
  glowTex: THREE_NS.Texture,
  color: number,
  opacity: number,
  scale: number,
  isDark: boolean,
): { sprite: THREE_NS.Sprite; material: THREE_NS.SpriteMaterial } {
  const material = new THREE.SpriteMaterial({
    map: glowTex,
    color,
    transparent: true,
    opacity,
    blending: glowBlending(THREE, isDark),
    depthWrite: false,
  });
  const sprite = new THREE.Sprite(material);
  sprite.scale.set(scale, scale, 1);
  return { sprite, material };
}

/**
 * Builds one beveled L-shaped square corner bracket matching `lattice-gate` SVG geometry.
 */
export function buildCornerBracketGeometry(
  THREE: typeof THREE_NS,
  spec: BracketSpec,
  scale = 1,
): THREE_NS.ExtrudeGeometry {
  const arm = spec.arm * scale;
  const thick = spec.thick * scale;
  const depth = spec.depth * scale;
  const shape = new THREE.Shape();
  shape.moveTo(0, 0);
  shape.lineTo(arm, 0);
  shape.lineTo(arm, thick);
  shape.lineTo(thick, thick);
  shape.lineTo(thick, arm);
  shape.lineTo(0, arm);
  shape.closePath();

  const geo = new THREE.ExtrudeGeometry(shape, {
    depth,
    bevelEnabled: true,
    bevelThickness: spec.bevelThickness * scale,
    bevelSize: spec.bevelSize * scale,
    bevelSegments: spec.bevelSegments,
    steps: 1,
  });
  geo.rotateX(Math.PI / 2);
  geo.translate(0, depth / 2, 0);
  return geo;
}

/**
 * Assembles the four inward-facing `lattice-gate` brackets around a group origin.
 */
export function buildLatticeBracketGroup(
  THREE: typeof THREE_NS,
  spec: BracketSpec,
  material: THREE_NS.MeshStandardMaterial,
  options: {
    scale?: number;
    edgeMaterial?: THREE_NS.LineBasicMaterial;
    edgeThresholdAngle?: number;
    nodeId?: string;
    pickables?: THREE_NS.Object3D[];
  } = {},
): { group: THREE_NS.Group; geometries: THREE_NS.BufferGeometry[] } {
  const scale = options.scale ?? 1;
  const group = new THREE.Group();
  const bracketGeo = buildCornerBracketGeometry(THREE, spec, scale);
  const geometries: THREE_NS.BufferGeometry[] = [bracketGeo];
  const edgeGeo = options.edgeMaterial ? new THREE.EdgesGeometry(bracketGeo, options.edgeThresholdAngle ?? 35) : null;
  if (edgeGeo) geometries.push(edgeGeo);

  const offset = spec.offset * scale;
  for (const corner of BRACKET_CORNER_TRANSFORMS) {
    const mesh = new THREE.Mesh(bracketGeo, material);
    mesh.position.set(corner.x * offset, 0, corner.z * offset);
    mesh.rotation.y = corner.rotY;
    if (options.nodeId) mesh.userData = { nodeId: options.nodeId };
    if (edgeGeo && options.edgeMaterial) {
      mesh.add(new THREE.LineSegments(edgeGeo, options.edgeMaterial));
    }
    group.add(mesh);
    if (options.pickables) options.pickables.push(mesh);
  }

  return { group, geometries };
}

export function buildReticleTicksGeometry(
  THREE: typeof THREE_NS,
  radius: number,
  count: number,
  majorEvery: number,
): THREE_NS.BufferGeometry {
  const pts: THREE_NS.Vector3[] = [];
  for (let i = 0; i < count; i++) {
    const a = (i / count) * Math.PI * 2;
    const len = i % majorEvery === 0 ? 0.16 : 0.075;
    const r0 = radius - len * 0.5;
    const r1 = radius + len * 0.5;
    pts.push(new THREE.Vector3(Math.cos(a) * r0, 0, Math.sin(a) * r0));
    pts.push(new THREE.Vector3(Math.cos(a) * r1, 0, Math.sin(a) * r1));
  }
  return new THREE.BufferGeometry().setFromPoints(pts);
}

export function buildNodeEntry(
  THREE: typeof THREE_NS,
  node: SceneNode,
  palette: ScenePalette,
  glowTex: THREE_NS.Texture,
  datumY: number,
  geometries: THREE_NS.BufferGeometry[],
  materials: THREE_NS.Material[],
  pickables: THREE_NS.Object3D[],
): SceneNodeEntry {
  const group = new THREE.Group();
  group.position.set(node.pos[0], node.pos[1], node.pos[2]);
  const s = node.scale ?? 1;
  group.userData = { nodeId: node.id };

  const kindColor = colorForNodeKind(node.kind, palette);
  const bodyMat = new THREE.MeshStandardMaterial({
    color: palette.surface,
    emissive: kindColor,
    emissiveIntensity: node.kind === 'core' ? 0.34 : 0.08,
    roughness: palette.isDark ? 0.24 : 0.46,
    metalness: palette.isDark ? 0.46 : 0.14,
    transparent: true,
    opacity: node.kind === 'db' ? 0.88 : 0.96,
  });
  const edgeMat = new THREE.LineBasicMaterial({
    color: kindColor,
    transparent: true,
    opacity: node.kind === 'core' ? 0.95 : 0.62,
  });
  materials.push(bodyMat, edgeMat);

  const entry: SceneNodeEntry = {
    id: node.id,
    kind: node.kind,
    group,
    bodyMat,
    edgeMat,
    baseY: node.pos[1],
  };

  // Vertical architectural drop-pin to datum floor plane for instant 3D depth legibility
  const dropDist = node.pos[1] - datumY;
  if (dropDist > 0.25) {
    const dropGeo = new THREE.BufferGeometry().setFromPoints([
      new THREE.Vector3(0, -0.14 * s, 0),
      new THREE.Vector3(0, -dropDist, 0),
    ]);
    const dropLineMat = new THREE.LineBasicMaterial({
      color: node.kind === 'core' ? palette.accent : palette.border,
      transparent: true,
      opacity: node.kind === 'core' ? 0.38 : 0.18,
    });
    group.add(new THREE.Line(dropGeo, dropLineMat));
    geometries.push(dropGeo);
    materials.push(dropLineMat);
    entry.dropLineMat = dropLineMat;
  }

  // Soft optical halo sprite behind active/core nodes
  const haloOpacity = node.kind === 'core' ? (palette.isDark ? 0.48 : 0.2) : palette.isDark ? 0.12 : 0.04;
  const haloScale = node.kind === 'core' ? 2.9 * s : 1.55 * s;
  const { sprite: halo, material: haloMat } = createGlowSprite(
    THREE,
    glowTex,
    kindColor,
    haloOpacity,
    haloScale,
    palette.isDark,
  );
  group.add(halo);
  materials.push(haloMat);
  entry.halo = halo;

  if (node.kind === 'core') {
    const bracketMat = new THREE.MeshStandardMaterial({
      color: palette.strong,
      emissive: palette.strong,
      emissiveIntensity: palette.isDark ? 0.12 : 0.02,
      roughness: 0.28,
      metalness: palette.isDark ? 0.55 : 0.22,
    });
    const built = buildLatticeBracketGroup(THREE, BRACKET_DEFAULTS, bracketMat, {
      scale: s,
      nodeId: node.id,
      pickables,
    });
    group.add(built.group);
    geometries.push(...built.geometries);
    materials.push(bracketMat);
    entry.bracketMat = bracketMat;

    // Crosshair reticle ticks between brackets
    const crossPoints = [
      new THREE.Vector3(-1.14 * s, 0, 0),
      new THREE.Vector3(-0.62 * s, 0, 0),
      new THREE.Vector3(0.62 * s, 0, 0),
      new THREE.Vector3(1.14 * s, 0, 0),
      new THREE.Vector3(0, 0, -1.14 * s),
      new THREE.Vector3(0, 0, -0.62 * s),
      new THREE.Vector3(0, 0, 0.62 * s),
      new THREE.Vector3(0, 0, 1.14 * s),
    ];
    const crossGeo = new THREE.BufferGeometry().setFromPoints(crossPoints);
    const crossMat = new THREE.LineBasicMaterial({
      color: palette.accentHover,
      transparent: true,
      opacity: 0.55,
    });
    group.add(new THREE.LineSegments(crossGeo, crossMat));
    geometries.push(crossGeo);
    materials.push(crossMat);

    // Subtle orbital halo ring hugging the core
    const orbitGeo = new THREE.TorusGeometry(0.95 * s, 0.012, 8, 64);
    const orbitMat = new THREE.MeshBasicMaterial({
      color: palette.accentHover,
      transparent: true,
      opacity: palette.isDark ? 0.35 : 0.28,
    });
    const orbit = new THREE.Mesh(orbitGeo, orbitMat);
    orbit.rotation.x = Math.PI * 0.42;
    orbit.rotation.y = 0.25;
    group.add(orbit);
    geometries.push(orbitGeo);
    materials.push(orbitMat);

    // Floating rotated crystal octahedron core
    const innerGroup = new THREE.Group();
    const diamondGeo = new THREE.OctahedronGeometry(0.46 * s, 0);
    const diamondMat = new THREE.MeshPhysicalMaterial({
      color: palette.accent,
      emissive: palette.accent,
      emissiveIntensity: palette.isDark ? 0.85 : 0.28,
      roughness: 0.14,
      metalness: 0.32,
      clearcoat: 1,
      clearcoatRoughness: 0.08,
      transparent: true,
      opacity: 0.94,
    });
    const diamondMesh = new THREE.Mesh(diamondGeo, diamondMat);
    diamondMesh.userData = { nodeId: node.id };
    const diamondEdges = new THREE.EdgesGeometry(diamondGeo, 12);
    const diamondEdgeMat = new THREE.LineBasicMaterial({
      color: palette.accentHover,
      transparent: true,
      opacity: 0.98,
    });
    diamondMesh.add(new THREE.LineSegments(diamondEdges, diamondEdgeMat));
    innerGroup.add(diamondMesh);
    group.add(innerGroup);
    pickables.push(diamondMesh);

    geometries.push(diamondGeo, diamondEdges);
    materials.push(diamondMat, diamondEdgeMat);

    entry.innerGroup = innerGroup;
    entry.coreSphere = diamondMesh;
    return entry;
  }

  let geo: THREE_NS.BufferGeometry;
  let topCapGeo: THREE_NS.BufferGeometry;
  let capY = 0;

  if (node.kind === 'db') {
    geo = new THREE.BoxGeometry(1.48 * s, 0.26 * s, 1.48 * s);
    topCapGeo = new THREE.BoxGeometry(1.18 * s, 0.03 * s, 1.18 * s);
    capY = 0.145 * s;
  } else if (node.kind === 'policy') {
    geo = new THREE.BoxGeometry(0.68 * s, 0.36 * s, 0.68 * s);
    geo.rotateY(Math.PI / 4);
    topCapGeo = new THREE.BoxGeometry(0.36 * s, 0.03 * s, 0.36 * s);
    topCapGeo.rotateY(Math.PI / 4);
    capY = 0.195 * s;
  } else if (node.kind === 'slice' || node.kind === 'integration') {
    geo = new THREE.BoxGeometry(0.86 * s, 0.26 * s, 0.86 * s);
    topCapGeo = new THREE.BoxGeometry(0.54 * s, 0.03 * s, 0.54 * s);
    capY = 0.145 * s;
  } else {
    geo = new THREE.BoxGeometry(0.68 * s, 0.2 * s, 0.68 * s);
    topCapGeo = new THREE.BoxGeometry(0.42 * s, 0.03 * s, 0.42 * s);
    capY = 0.115 * s;
  }

  const mesh = new THREE.Mesh(geo, bodyMat);
  mesh.userData = { nodeId: node.id };
  const edges = new THREE.EdgesGeometry(geo, 22);
  mesh.add(new THREE.LineSegments(edges, edgeMat));
  group.add(mesh);
  pickables.push(mesh);

  const capMat = new THREE.MeshBasicMaterial({
    color: kindColor,
    transparent: true,
    opacity: node.kind === 'db' ? 0.38 : 0.24,
  });
  const cap = new THREE.Mesh(topCapGeo, capMat);
  cap.position.y = capY;
  group.add(cap);

  geometries.push(geo, edges, topCapGeo);
  materials.push(capMat);
  entry.capMat = capMat;
  return entry;
}

export function setGridAppearance(
  THREE: typeof THREE_NS,
  material: THREE_NS.Material | THREE_NS.Material[],
  opacity: number,
  colorHex: number,
): void {
  const list = Array.isArray(material) ? material : [material];
  for (const m of list) {
    m.transparent = true;
    m.opacity = opacity;
    if ('color' in m && m.color instanceof THREE.Color) m.color.setHex(colorHex);
  }
}

export function disposeSceneResources(geometries: THREE_NS.BufferGeometry[], materials: THREE_NS.Material[]): void {
  for (const g of geometries) g.dispose();
  for (const m of materials) m.dispose();
}
