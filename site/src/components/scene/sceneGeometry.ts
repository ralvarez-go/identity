import type * as THREE_NS from 'three';

import type { NodeKind, SceneNode } from '../../data/architecture3d';
import { colorForNodeKind, type ScenePalette } from './sceneTheme';

export interface SceneNodeEntry {
  id: string;
  kind: NodeKind;
  group: THREE_NS.Group;
  bodyMat: THREE_NS.MeshStandardMaterial;
  edgeMat: THREE_NS.LineBasicMaterial;
  bracketMat?: THREE_NS.MeshStandardMaterial;
  innerGroup?: THREE_NS.Group;
  coreSphere?: THREE_NS.Mesh;
  baseY: number;
}

/**
 * Builds one L-shaped square corner bracket matching `lattice-gate` SVG geometry
 * (arm length 7/32, stroke thickness 2.6/32 centered around the origin).
 */
function buildBracketGeometry(THREE: typeof THREE_NS, scale: number): THREE_NS.ExtrudeGeometry {
  const arm = 0.48 * scale;
  const thick = 0.16 * scale;
  const shape = new THREE.Shape();
  shape.moveTo(0, 0);
  shape.lineTo(arm, 0);
  shape.lineTo(arm, thick);
  shape.lineTo(thick, thick);
  shape.lineTo(thick, arm);
  shape.lineTo(0, arm);
  shape.closePath();

  const geo = new THREE.ExtrudeGeometry(shape, {
    depth: 0.18 * scale,
    bevelEnabled: false,
    steps: 1,
  });
  geo.rotateX(Math.PI / 2);
  geo.translate(0, 0.09 * scale, 0);
  return geo;
}

export function buildNodeEntry(
  THREE: typeof THREE_NS,
  node: SceneNode,
  palette: ScenePalette,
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
    emissiveIntensity: node.kind === 'core' ? 0.28 : 0.06,
    roughness: palette.isDark ? 0.32 : 0.52,
    metalness: palette.isDark ? 0.34 : 0.12,
    transparent: true,
    opacity: node.kind === 'db' ? 0.88 : 0.96,
  });
  const edgeMat = new THREE.LineBasicMaterial({
    color: kindColor,
    transparent: true,
    opacity: node.kind === 'core' ? 0.95 : 0.55,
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

  if (node.kind === 'core') {
    // 3D lattice-gate: 4 inward-facing square corner brackets + rotated diamond core
    const bracketMat = new THREE.MeshStandardMaterial({
      color: palette.strong,
      emissive: palette.strong,
      emissiveIntensity: palette.isDark ? 0.12 : 0.02,
      roughness: 0.35,
      metalness: 0.25,
    });
    const bracketGeo = buildBracketGeometry(THREE, s);
    const offset = 0.86 * s;
    const corners: Array<{ x: number; z: number; rotY: number }> = [
      { x: -offset, z: -offset, rotY: 0 },
      { x: offset, z: -offset, rotY: -Math.PI / 2 },
      { x: offset, z: offset, rotY: Math.PI },
      { x: -offset, z: offset, rotY: Math.PI / 2 },
    ];
    for (const c of corners) {
      const m = new THREE.Mesh(bracketGeo, bracketMat);
      m.position.set(c.x, 0, c.z);
      m.rotation.y = c.rotY;
      m.userData = { nodeId: node.id };
      group.add(m);
      pickables.push(m);
    }
    geometries.push(bracketGeo);
    materials.push(bracketMat);
    entry.bracketMat = bracketMat;

    // Subtle negative-space crosshair reticle ticks between brackets
    const crossPoints = [
      new THREE.Vector3(-1.12 * s, 0, 0),
      new THREE.Vector3(-0.62 * s, 0, 0),
      new THREE.Vector3(0.62 * s, 0, 0),
      new THREE.Vector3(1.12 * s, 0, 0),
      new THREE.Vector3(0, 0, -1.12 * s),
      new THREE.Vector3(0, 0, -0.62 * s),
      new THREE.Vector3(0, 0, 0.62 * s),
      new THREE.Vector3(0, 0, 1.12 * s),
    ];
    const crossGeo = new THREE.BufferGeometry().setFromPoints(crossPoints);
    const crossMat = new THREE.LineBasicMaterial({
      color: palette.border,
      transparent: true,
      opacity: 0.65,
    });
    group.add(new THREE.LineSegments(crossGeo, crossMat));
    geometries.push(crossGeo);
    materials.push(crossMat);

    // Floating rotated precision diamond (octahedron) core in brand indigo
    const innerGroup = new THREE.Group();
    const diamondGeo = new THREE.OctahedronGeometry(0.46 * s, 0);
    const diamondMat = new THREE.MeshStandardMaterial({
      color: palette.accent,
      emissive: palette.accent,
      emissiveIntensity: palette.isDark ? 0.55 : 0.22,
      roughness: 0.22,
      metalness: 0.4,
      transparent: true,
      opacity: 0.94,
    });
    const diamondMesh = new THREE.Mesh(diamondGeo, diamondMat);
    diamondMesh.userData = { nodeId: node.id };
    const diamondEdges = new THREE.EdgesGeometry(diamondGeo, 15);
    const diamondEdgeMat = new THREE.LineBasicMaterial({
      color: palette.accentHover,
      transparent: true,
      opacity: 0.95,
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
  if (node.kind === 'db') {
    geo = new THREE.BoxGeometry(1.42 * s, 0.24 * s, 1.42 * s);
  } else if (node.kind === 'policy') {
    geo = new THREE.BoxGeometry(0.66 * s, 0.36 * s, 0.66 * s);
    geo.rotateY(Math.PI / 4);
  } else if (node.kind === 'slice' || node.kind === 'integration') {
    geo = new THREE.BoxGeometry(0.84 * s, 0.26 * s, 0.84 * s);
  } else {
    geo = new THREE.BoxGeometry(0.66 * s, 0.2 * s, 0.66 * s);
  }

  const mesh = new THREE.Mesh(geo, bodyMat);
  mesh.userData = { nodeId: node.id };
  const edges = new THREE.EdgesGeometry(geo, 22);
  mesh.add(new THREE.LineSegments(edges, edgeMat));
  group.add(mesh);
  pickables.push(mesh);
  geometries.push(geo, edges);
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
