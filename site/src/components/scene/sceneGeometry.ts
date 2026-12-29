import type * as THREE_NS from 'three';

import type { NodeKind, SceneNode } from '../../data/architecture3d';
import { INNER_HEX_POINTS, OUTER_HEX_POINTS } from '../BrandMark';
import { colorForNodeKind, type ScenePalette } from './sceneTheme';

export interface SceneNodeEntry {
  id: string;
  kind: NodeKind;
  group: THREE_NS.Group;
  bodyMat: THREE_NS.MeshStandardMaterial;
  edgeMat: THREE_NS.LineBasicMaterial;
  innerGroup?: THREE_NS.Group;
  coreSphere?: THREE_NS.Mesh;
  baseY: number;
}

/** Converts 2D BrandMark SVG coordinates (center 16,16) into a Three.js Shape. */
export function brandHexShape(
  THREE: typeof THREE_NS,
  points: ReadonlyArray<readonly [number, number]>,
  scale: number,
  holePoints?: ReadonlyArray<readonly [number, number]>,
): THREE_NS.Shape {
  const shape = new THREE.Shape();
  points.forEach(([x, y], idx) => {
    const sx = (x - 16) * scale;
    const sy = -(y - 16) * scale;
    if (idx === 0) shape.moveTo(sx, sy);
    else shape.lineTo(sx, sy);
  });
  shape.closePath();

  if (holePoints) {
    const hole = new THREE.Path();
    holePoints.forEach(([x, y], idx) => {
      const hx = (x - 16) * scale;
      const hy = -(y - 16) * scale;
      if (idx === 0) hole.moveTo(hx, hy);
      else hole.lineTo(hx, hy);
    });
    hole.closePath();
    shape.holes.push(hole);
  }

  return shape;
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
    emissiveIntensity: node.kind === 'core' ? 0.24 : 0.06,
    roughness: palette.isDark ? 0.35 : 0.55,
    metalness: palette.isDark ? 0.38 : 0.12,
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
    const outerShape = brandHexShape(THREE, OUTER_HEX_POINTS, 0.068 * s, INNER_HEX_POINTS);
    const outerGeo = new THREE.ExtrudeGeometry(outerShape, {
      depth: 0.28 * s,
      bevelEnabled: true,
      bevelSegments: 2,
      steps: 1,
      bevelSize: 0.035 * s,
      bevelThickness: 0.035 * s,
    });
    outerGeo.center();
    outerGeo.rotateX(Math.PI / 2);

    const outerMesh = new THREE.Mesh(outerGeo, bodyMat);
    outerMesh.userData = { nodeId: node.id };
    const outerEdges = new THREE.EdgesGeometry(outerGeo, 28);
    outerMesh.add(new THREE.LineSegments(outerEdges, edgeMat));
    group.add(outerMesh);
    pickables.push(outerMesh);
    geometries.push(outerGeo, outerEdges);

    const innerGroup = new THREE.Group();
    const innerShape = brandHexShape(THREE, INNER_HEX_POINTS, 0.062 * s);
    const innerGeo = new THREE.ExtrudeGeometry(innerShape, {
      depth: 0.22 * s,
      bevelEnabled: true,
      bevelSegments: 1,
      steps: 1,
      bevelSize: 0.02 * s,
      bevelThickness: 0.02 * s,
    });
    innerGeo.center();
    innerGeo.rotateX(Math.PI / 2);

    const innerMat = new THREE.MeshStandardMaterial({
      color: palette.accent,
      emissive: palette.accent,
      emissiveIntensity: palette.isDark ? 0.45 : 0.2,
      roughness: 0.25,
      metalness: 0.5,
      transparent: true,
      opacity: 0.36,
    });
    const innerMesh = new THREE.Mesh(innerGeo, innerMat);
    innerMesh.userData = { nodeId: node.id };
    const innerEdges = new THREE.EdgesGeometry(innerGeo, 24);
    innerMesh.add(new THREE.LineSegments(innerEdges, edgeMat));
    innerGroup.add(innerMesh);
    group.add(innerGroup);
    pickables.push(innerMesh);
    geometries.push(innerGeo, innerEdges);
    materials.push(innerMat);

    const sphereGeo = new THREE.SphereGeometry(0.17 * s, 20, 20);
    const sphereMat = new THREE.MeshBasicMaterial({ color: palette.accentHover });
    const coreSphere = new THREE.Mesh(sphereGeo, sphereMat);
    coreSphere.userData = { nodeId: node.id };
    group.add(coreSphere);
    geometries.push(sphereGeo);
    materials.push(sphereMat);

    const orbitGeo = new THREE.TorusGeometry(1.08 * s, 0.012, 8, 64);
    const orbitMat = new THREE.MeshBasicMaterial({
      color: palette.accent,
      transparent: true,
      opacity: 0.28,
    });
    const orbit = new THREE.Mesh(orbitGeo, orbitMat);
    orbit.rotation.x = Math.PI / 2;
    innerGroup.add(orbit);
    geometries.push(orbitGeo);
    materials.push(orbitMat);

    entry.innerGroup = innerGroup;
    entry.coreSphere = coreSphere;
    return entry;
  }

  let geo: THREE_NS.BufferGeometry;
  if (node.kind === 'db') {
    geo = new THREE.CylinderGeometry(0.76 * s, 0.82 * s, 0.28 * s, 6);
  } else if (node.kind === 'policy') {
    geo = new THREE.CylinderGeometry(0.42 * s, 0.52 * s, 0.44 * s, 6);
  } else {
    const radius = node.kind === 'slice' || node.kind === 'integration' ? 0.52 * s : 0.42 * s;
    const height = node.kind === 'leaf' ? 0.22 * s : 0.34 * s;
    geo = new THREE.CylinderGeometry(radius, radius, height, 6);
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
