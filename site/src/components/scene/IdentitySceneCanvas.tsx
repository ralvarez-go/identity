import { useEffect, useRef } from 'react';
import type * as THREE_NS from 'three';

import { FLOW_SPECS, type FlowId, type SceneGraph } from '../../data/architecture3d';
import { ARCH_SCENE_CONFIG, MAX_FRAME_DT, MAX_PIXEL_RATIO, POINTER_DRAG_THRESHOLD_PX } from './sceneConfig';
import {
  acquireWebGLContext,
  buildNodeEntry,
  createGlowSprite,
  disposeSceneResources,
  glowBlending,
  type SceneNodeEntry,
  setGridAppearance,
} from './sceneGeometry';
import { colorForNodeKind, createGlowTexture, observeThemeChange, readScenePalette } from './sceneTheme';

export interface SceneCanvasHandle {
  resetView: () => void;
  zoom: (factor: number) => void;
}

export function IdentitySceneCanvas({
  graph,
  selectedId,
  activeFlowId,
  activeStepNodeId,
  playing,
  onSelect,
  onFlowStep,
  onUnavailable,
  controlRef,
}: {
  graph: SceneGraph;
  selectedId: string;
  activeFlowId: FlowId;
  activeStepNodeId?: string;
  playing: boolean;
  onSelect: (id: string) => void;
  onFlowStep: (stepIndex: number) => void;
  onUnavailable: () => void;
  controlRef: React.RefObject<SceneCanvasHandle | null>;
}) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const labelsRef = useRef<Map<string, HTMLSpanElement>>(new Map());
  const selectedRef = useRef(selectedId);
  const activeStepNodeRef = useRef(activeStepNodeId);
  const playingRef = useRef(playing);
  const flowIdRef = useRef(activeFlowId);
  const onSelectRef = useRef(onSelect);
  const onFlowStepRef = useRef(onFlowStep);
  const onUnavailableRef = useRef(onUnavailable);

  selectedRef.current = selectedId;
  activeStepNodeRef.current = activeStepNodeId;
  playingRef.current = playing;
  flowIdRef.current = activeFlowId;
  onSelectRef.current = onSelect;
  onFlowStepRef.current = onFlowStep;
  onUnavailableRef.current = onUnavailable;

  useEffect(() => {
    const host = hostRef.current;
    const canvas = canvasRef.current;
    if (!host || !canvas) return;

    const testCtx = acquireWebGLContext(canvas, false);
    if (!testCtx) {
      onUnavailableRef.current();
      return;
    }

    let disposed = false;
    let rafId = 0;
    let inView = true;
    let docVisible = !document.hidden;
    const cleanupFns: Array<() => void> = [];

    (async () => {
      const THREE = await import('three');
      const { OrbitControls } = await import('three/examples/jsm/controls/OrbitControls.js');
      if (disposed) return;

      let renderer: THREE_NS.WebGLRenderer;
      try {
        renderer = new THREE.WebGLRenderer({
          canvas,
          context: testCtx as WebGLRenderingContext,
          antialias: true,
          powerPreference: 'high-performance',
        });
      } catch {
        onUnavailableRef.current();
        return;
      }

      const handleContextLost = (e: Event) => {
        e.preventDefault();
        if (!disposed) onUnavailableRef.current();
      };
      canvas.addEventListener('webglcontextlost', handleContextLost, false);
      cleanupFns.push(() => canvas.removeEventListener('webglcontextlost', handleContextLost));

      const cfg = ARCH_SCENE_CONFIG;
      let palette = readScenePalette(THREE);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, MAX_PIXEL_RATIO));
      renderer.setClearColor(palette.bg, 1);

      const scene = new THREE.Scene();
      scene.fog = new THREE.FogExp2(palette.bg, cfg.fogDensity);

      const camera = new THREE.PerspectiveCamera(
        cfg.fov,
        Math.max(host.clientWidth, 1) / Math.max(host.clientHeight, 1),
        cfg.near,
        cfg.far,
      );
      camera.position.set(graph.cameraPos[0], graph.cameraPos[1], graph.cameraPos[2]);

      const controls = new OrbitControls(camera, canvas);
      controls.target.set(graph.target[0], graph.target[1], graph.target[2]);
      controls.enableDamping = true;
      controls.dampingFactor = cfg.dampingFactor;
      controls.enablePan = false;
      controls.enableZoom = false;
      controls.minDistance = cfg.minDistance;
      controls.maxDistance = cfg.maxDistance;
      controls.maxPolarAngle = cfg.maxPolarAngle;
      controls.minPolarAngle = cfg.minPolarAngle;
      controls.update();

      controlRef.current = {
        resetView: () => {
          camera.position.set(graph.cameraPos[0], graph.cameraPos[1], graph.cameraPos[2]);
          controls.target.set(graph.target[0], graph.target[1], graph.target[2]);
          controls.update();
          renderer.render(scene, camera);
        },
        zoom: (factor: number) => {
          const offset = camera.position.clone().sub(controls.target);
          const nextLen = THREE.MathUtils.clamp(offset.length() * factor, controls.minDistance, controls.maxDistance);
          offset.setLength(nextLen);
          camera.position.copy(controls.target).add(offset);
          controls.update();
          renderer.render(scene, camera);
        },
      };

      const glowTex = createGlowTexture(THREE);
      const initialLights = palette.isDark ? cfg.lightIntensity.dark : cfg.lightIntensity.light;

      const ambient = new THREE.AmbientLight(0xffffff, initialLights.ambient);
      const keyLight = new THREE.DirectionalLight(0xffffff, initialLights.key);
      keyLight.position.set(8, 12, 7);
      const rimLight = new THREE.DirectionalLight(palette.accent, initialLights.rim);
      rimLight.position.set(-8, 4, -8);
      const fillLight = new THREE.DirectionalLight(palette.accentHover, initialLights.fill);
      fillLight.position.set(0, -6, 6);
      scene.add(ambient, keyLight, rimLight, fillLight);

      const datumY = graph.id === 'domains' ? cfg.datumY.domains : cfg.datumY.other;
      const gridHelper = new THREE.GridHelper(cfg.gridSize, cfg.gridDivisions, palette.border, palette.border);
      gridHelper.position.y = datumY;
      setGridAppearance(THREE, gridHelper.material, palette.isDark ? 0.26 : 0.3, palette.border);
      scene.add(gridHelper);

      const geometries: THREE_NS.BufferGeometry[] = [];
      const materials: THREE_NS.Material[] = [];

      // Concentric architectural datum rings marking dependency tiers
      const ringRadius = graph.id === 'adapters' ? 4.55 : graph.id === 'domains' ? 3.0 : 3.55;
      const ringRadii =
        graph.id === 'adapters' ? [2.35, 4.55, 5.4] : [ringRadius * 0.62, ringRadius, ringRadius * 1.32];
      const ringMats: THREE_NS.MeshBasicMaterial[] = [];
      ringRadii.forEach((r, i) => {
        const ringGeo = new THREE.RingGeometry(r - cfg.ringWidth, r + cfg.ringWidth, cfg.ringSegments);
        ringGeo.rotateX(-Math.PI / 2);
        const ringMat = new THREE.MeshBasicMaterial({
          color: i === 1 ? palette.accent : palette.border,
          transparent: true,
          opacity: i === 1 ? (palette.isDark ? 0.32 : 0.34) : palette.isDark ? 0.16 : 0.22,
          side: THREE.DoubleSide,
        });
        const floorRing = new THREE.Mesh(ringGeo, ringMat);
        floorRing.position.y = datumY + 0.02;
        scene.add(floorRing);
        geometries.push(ringGeo);
        materials.push(ringMat);
        ringMats.push(ringMat);
      });

      const pickables: THREE_NS.Object3D[] = [];
      const nodesById = new Map<string, SceneNodeEntry>();

      for (const node of graph.nodes) {
        const entry = buildNodeEntry(THREE, node, palette, glowTex, datumY, geometries, materials, pickables);
        scene.add(entry.group);
        nodesById.set(node.id, entry);
      }

      // Subtle atmospheric orbital dust
      const dCfg = cfg.dust;
      const dustPos = new Float32Array(dCfg.count * 3);
      for (let i = 0; i < dCfg.count; i++) {
        const a = i * dCfg.goldenAngle;
        const r = dCfg.baseRadius + ((i * 29) % dCfg.radiusMod) * dCfg.radiusStep;
        dustPos[i * 3] = Math.cos(a) * r;
        dustPos[i * 3 + 1] = datumY + 0.5 + ((i * 13) % 11) * 0.48;
        dustPos[i * 3 + 2] = Math.sin(a) * r;
      }
      const dustGeo = new THREE.BufferGeometry();
      dustGeo.setAttribute('position', new THREE.BufferAttribute(dustPos, 3));
      const dustMat = new THREE.PointsMaterial({
        map: glowTex,
        color: palette.accentHover,
        size: palette.isDark ? dCfg.darkSize : dCfg.lightSize,
        transparent: true,
        opacity: palette.isDark ? dCfg.darkOpacity : dCfg.lightOpacity,
        blending: glowBlending(THREE, palette.isDark),
        depthWrite: false,
      });
      const dust = new THREE.Points(dustGeo, dustMat);
      scene.add(dust);
      geometries.push(dustGeo);
      materials.push(dustMat);

      interface EdgeEntry {
        from: string;
        to: string;
        tone: 'accent' | 'muted' | 'warn';
        curve: THREE_NS.QuadraticBezierCurve3;
        tubeMat: THREE_NS.MeshBasicMaterial;
        pulse: THREE_NS.Mesh;
        pulseMat: THREE_NS.MeshBasicMaterial;
        pulseHalo: THREE_NS.Sprite;
        pulseHaloMat: THREE_NS.SpriteMaterial;
        speed: number;
        offset: number;
      }

      const edges: EdgeEntry[] = [];
      const pulseGeo = new THREE.SphereGeometry(cfg.edge.pulseRadius, 12, 12);
      geometries.push(pulseGeo);

      graph.edges.forEach((edge, idx) => {
        const from = nodesById.get(edge.from);
        const to = nodesById.get(edge.to);
        if (!from || !to) return;

        const p0 = from.group.position.clone();
        const p2 = to.group.position.clone();
        const mid = p0.clone().lerp(p2, 0.5);
        mid.y += Math.min(0.52, p0.distanceTo(p2) * 0.095);

        const curve = new THREE.QuadraticBezierCurve3(p0, mid, p2);
        const tone = edge.tone ?? 'accent';
        const lineColor = tone === 'warn' ? palette.warn : tone === 'muted' ? palette.border : palette.accent;
        const tubeGeo = new THREE.TubeGeometry(
          curve,
          cfg.edge.tubeSegments,
          tone === 'muted' ? cfg.edge.mutedRadius : cfg.edge.accentRadius,
          cfg.edge.tubeRadialSegments,
          false,
        );
        const tubeMat = new THREE.MeshBasicMaterial({
          color: lineColor,
          transparent: true,
          opacity: tone === 'muted' ? 0.34 : 0.58,
        });
        scene.add(new THREE.Mesh(tubeGeo, tubeMat));

        const packetColor = tone === 'warn' ? palette.warn : palette.accentHover;
        const pulseMat = new THREE.MeshBasicMaterial({
          color: packetColor,
          transparent: true,
          opacity: 0.95,
        });
        const pulse = new THREE.Mesh(pulseGeo, pulseMat);
        const { sprite: pulseHalo, material: pulseHaloMat } = createGlowSprite(
          THREE,
          glowTex,
          packetColor,
          palette.isDark ? 0.62 : 0.25,
          cfg.edge.pulseHaloScale,
          palette.isDark,
        );
        pulse.add(pulseHalo);
        scene.add(pulse);

        geometries.push(tubeGeo);
        materials.push(tubeMat, pulseMat, pulseHaloMat);
        edges.push({
          from: edge.from,
          to: edge.to,
          tone,
          curve,
          tubeMat,
          pulse,
          pulseMat,
          pulseHalo,
          pulseHaloMat,
          speed: cfg.edge.baseSpeed + (idx % 4) * cfg.edge.speedStep,
          offset: (idx * cfg.edge.offsetStep) % 1,
        });
      });

      const flowOrbGeo = new THREE.SphereGeometry(cfg.flow.orbRadius, 16, 16);
      const flowOrbMat = new THREE.MeshBasicMaterial({ color: palette.accentHover });
      const flowOrb = new THREE.Mesh(flowOrbGeo, flowOrbMat);
      const { sprite: flowHalo, material: flowHaloMat } = createGlowSprite(
        THREE,
        glowTex,
        palette.accentHover,
        palette.isDark ? 0.85 : 0.35,
        cfg.flow.orbHaloScale,
        palette.isDark,
      );
      flowOrb.add(flowHalo);
      flowOrb.visible = graph.id === 'flows';
      scene.add(flowOrb);
      geometries.push(flowOrbGeo);
      materials.push(flowOrbMat, flowHaloMat);

      cleanupFns.push(
        observeThemeChange(() => {
          palette = readScenePalette(THREE);
          const lights = palette.isDark ? cfg.lightIntensity.dark : cfg.lightIntensity.light;
          const blending = glowBlending(THREE, palette.isDark);
          renderer.setClearColor(palette.bg, 1);
          scene.fog = new THREE.FogExp2(palette.bg, cfg.fogDensity);
          ambient.intensity = lights.ambient;
          keyLight.intensity = lights.key;
          rimLight.color.setHex(palette.accent);
          rimLight.intensity = lights.rim;
          fillLight.color.setHex(palette.accentHover);
          fillLight.intensity = lights.fill;
          setGridAppearance(THREE, gridHelper.material, palette.isDark ? 0.26 : 0.3, palette.border);
          ringMats.forEach((rm, i) => {
            rm.color.setHex(i === 1 ? palette.accent : palette.border);
            rm.opacity = i === 1 ? (palette.isDark ? 0.32 : 0.34) : palette.isDark ? 0.16 : 0.22;
          });
          dustMat.color.setHex(palette.accentHover);
          dustMat.size = palette.isDark ? dCfg.darkSize : dCfg.lightSize;
          dustMat.opacity = palette.isDark ? dCfg.darkOpacity : dCfg.lightOpacity;
          dustMat.blending = blending;
          flowOrbMat.color.setHex(palette.accentHover);
          flowHaloMat.color.setHex(palette.accentHover);
          flowHaloMat.blending = blending;

          for (const entry of nodesById.values()) {
            const c = colorForNodeKind(entry.kind, palette);
            entry.bodyMat.color.setHex(palette.surface);
            entry.bodyMat.emissive.setHex(c);
            entry.edgeMat.color.setHex(c);
            if (entry.capMat) entry.capMat.color.setHex(c);
            if (entry.dropLineMat)
              entry.dropLineMat.color.setHex(entry.kind === 'core' ? palette.accent : palette.border);
            if (entry.halo) {
              const hm = entry.halo.material as THREE_NS.SpriteMaterial;
              hm.color.setHex(c);
              hm.blending = blending;
            }
            if (entry.bracketMat) {
              entry.bracketMat.color.setHex(palette.strong);
              entry.bracketMat.emissive.setHex(palette.strong);
              entry.bracketMat.emissiveIntensity = palette.isDark ? 0.12 : 0.02;
            }
            if (entry.coreSphere) {
              const coreMat = entry.coreSphere.material as THREE_NS.MeshPhysicalMaterial;
              coreMat.color.setHex(palette.accent);
              coreMat.emissive.setHex(palette.accent);
              coreMat.emissiveIntensity = palette.isDark ? 0.85 : 0.28;
            }
          }
          for (const e of edges) {
            const lineColor = e.tone === 'warn' ? palette.warn : e.tone === 'muted' ? palette.border : palette.accent;
            const packetColor = e.tone === 'warn' ? palette.warn : palette.accentHover;
            e.tubeMat.color.setHex(lineColor);
            e.pulseMat.color.setHex(packetColor);
            e.pulseHaloMat.color.setHex(packetColor);
            e.pulseHaloMat.blending = blending;
          }
          renderer.render(scene, camera);
        }),
      );

      const raycaster = new THREE.Raycaster();
      const pointer = new THREE.Vector2();
      let downX = 0;
      let downY = 0;
      let hoveredId: string | null = null;

      const updatePointer = (e: PointerEvent) => {
        const rect = canvas.getBoundingClientRect();
        pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
        pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
      };

      const onPointerMove = (e: PointerEvent) => {
        updatePointer(e);
        raycaster.setFromCamera(pointer, camera);
        const hits = raycaster.intersectObjects(pickables, false);
        const hitId = hits[0]?.object?.userData?.nodeId;
        hoveredId = typeof hitId === 'string' ? hitId : null;
        canvas.style.cursor = hoveredId ? 'pointer' : 'grab';
      };

      const onPointerLeave = () => {
        hoveredId = null;
        canvas.style.cursor = 'grab';
      };

      const onPointerDown = (e: PointerEvent) => {
        downX = e.clientX;
        downY = e.clientY;
        canvas.style.cursor = 'grabbing';
      };

      const onPointerUp = (e: PointerEvent) => {
        canvas.style.cursor = hoveredId ? 'pointer' : 'grab';
        if (Math.hypot(e.clientX - downX, e.clientY - downY) > POINTER_DRAG_THRESHOLD_PX) return;
        updatePointer(e);
        raycaster.setFromCamera(pointer, camera);
        const hits = raycaster.intersectObjects(pickables, false);
        const hitId = hits[0]?.object?.userData?.nodeId;
        if (typeof hitId === 'string') onSelectRef.current(hitId);
      };

      canvas.addEventListener('pointermove', onPointerMove, { passive: true });
      canvas.addEventListener('pointerleave', onPointerLeave, { passive: true });
      canvas.addEventListener('pointerdown', onPointerDown);
      canvas.addEventListener('pointerup', onPointerUp);
      cleanupFns.push(() => {
        canvas.removeEventListener('pointermove', onPointerMove);
        canvas.removeEventListener('pointerleave', onPointerLeave);
        canvas.removeEventListener('pointerdown', onPointerDown);
        canvas.removeEventListener('pointerup', onPointerUp);
      });

      const resize = () => {
        const w = Math.max(host.clientWidth, 1);
        const h = Math.max(host.clientHeight, 1);
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
        renderer.setSize(w, h, false);
        renderer.render(scene, camera);
      };
      resize();
      const ro = new ResizeObserver(resize);
      ro.observe(host);
      cleanupFns.push(() => ro.disconnect());

      const io = new IntersectionObserver(
        (entries) => {
          inView = entries.some((entry) => entry.isIntersecting);
        },
        { threshold: 0.05 },
      );
      io.observe(host);
      cleanupFns.push(() => io.disconnect());

      const onVisibility = () => {
        docVisible = !document.hidden;
      };
      document.addEventListener('visibilitychange', onVisibility);
      cleanupFns.push(() => document.removeEventListener('visibilitychange', onVisibility));

      let elapsed = 0;
      let lastTime = performance.now();
      let lastReportedStep = -1;
      const projVec = new THREE.Vector3();

      const updateProjectedLabels = () => {
        const w = host.clientWidth;
        const h = host.clientHeight;
        if (w <= 0 || h <= 0) return;
        const activeId = selectedRef.current;
        const stepId = activeStepNodeRef.current;
        const focusId = hoveredId ?? activeId;

        nodesById.forEach((entry, id) => {
          const el = labelsRef.current.get(id);
          if (!el) return;
          projVec.set(
            entry.group.position.x,
            entry.group.position.y + (entry.kind === 'core' ? 0.68 : 0.44),
            entry.group.position.z,
          );
          projVec.project(camera);
          const visible = projVec.z >= -1 && projVec.z <= 1;
          const isFocus = id === focusId || id === activeId || id === stepId;
          const isNeighbor = edges.some(
            (e) => (e.from === focusId && e.to === id) || (e.to === focusId && e.from === id),
          );
          const x = (projVec.x * 0.5 + 0.5) * w;
          const y = (-projVec.y * 0.5 + 0.5) * h;
          el.style.transform = `translate3d(${x.toFixed(1)}px, ${y.toFixed(1)}px, 0) translate(-50%, -100%)`;
          el.style.opacity = !visible
            ? '0'
            : isFocus
              ? cfg.labelOpacity.focus
              : isNeighbor
                ? cfg.labelOpacity.neighbor
                : graph.id === 'adapters'
                  ? cfg.labelOpacity.adaptersIdle
                  : cfg.labelOpacity.defaultIdle;
          el.classList.toggle('is-active', isFocus);
        });
      };

      const motion = cfg.nodeMotion;
      const renderFrame = (now: number) => {
        const dt = Math.min((now - lastTime) / 1000, MAX_FRAME_DT);
        lastTime = now;

        const isActive = playingRef.current && inView && docVisible;
        if (isActive) elapsed += dt;

        const selected = selectedRef.current;
        const focusId = hoveredId ?? selected;
        const flowSpec = graph.id === 'flows' ? FLOW_SPECS[flowIdRef.current] : null;
        let flowStepIdx = 0;
        let flowLocalT = 0;
        if (flowSpec) {
          const totalCycle = flowSpec.steps.length * cfg.flow.stepDurationSec;
          const cyclePos = elapsed % totalCycle;
          flowStepIdx = Math.floor(cyclePos / cfg.flow.stepDurationSec);
          flowLocalT = (cyclePos % cfg.flow.stepDurationSec) / cfg.flow.stepDurationSec;
          if (flowStepIdx !== lastReportedStep) {
            lastReportedStep = flowStepIdx;
            onFlowStepRef.current(flowStepIdx);
          }
        }
        const activeStep = flowSpec ? flowSpec.steps[flowStepIdx] : null;

        dust.rotation.y = elapsed * 0.03;

        nodesById.forEach((entry, id) => {
          const isSelected = id === selected || activeStep?.nodeId === id;
          const isHovered = id === hoveredId;
          const targetIntensity = isSelected ? 0.72 : isHovered ? 0.48 : entry.kind === 'core' ? 0.34 : 0.08;
          entry.bodyMat.emissiveIntensity += (targetIntensity - entry.bodyMat.emissiveIntensity) * motion.emissiveLerp;
          entry.edgeMat.opacity +=
            ((isSelected || isHovered ? 1 : entry.kind === 'core' ? 0.95 : 0.5) - entry.edgeMat.opacity) *
            motion.opacityLerp;
          if (entry.capMat) {
            const targetCap = isSelected ? 0.78 : isHovered ? 0.55 : entry.kind === 'db' ? 0.36 : 0.22;
            entry.capMat.opacity += (targetCap - entry.capMat.opacity) * motion.opacityLerp;
          }
          if (entry.halo) {
            const hm = entry.halo.material as THREE_NS.SpriteMaterial;
            const targetHalo = isSelected
              ? palette.isDark
                ? 0.58
                : 0.26
              : isHovered
                ? palette.isDark
                  ? 0.4
                  : 0.18
                : entry.kind === 'core'
                  ? palette.isDark
                    ? 0.46
                    : 0.18
                  : palette.isDark
                    ? 0.1
                    : 0.03;
            hm.opacity += (targetHalo - hm.opacity) * motion.haloLerp;
          }
          if (entry.dropLineMat) {
            const targetDrop = isSelected || isHovered ? 0.65 : entry.kind === 'core' ? 0.36 : 0.16;
            entry.dropLineMat.opacity += (targetDrop - entry.dropLineMat.opacity) * motion.opacityLerp;
          }

          if (entry.innerGroup) {
            entry.innerGroup.rotation.y = elapsed * motion.coreSpin;
            entry.innerGroup.position.y = Math.sin(elapsed * motion.coreBobSpeed) * motion.coreBobAmp;
          } else if (entry.kind !== 'db') {
            const bob = isActive
              ? Math.sin(elapsed * motion.bobSpeed + entry.group.position.x * 0.8) * motion.bobAmp
              : 0;
            const lift = isHovered ? motion.hoverLift : isSelected ? motion.selectedLift : 0;
            const targetY = entry.baseY + bob + lift;
            entry.group.position.y += (targetY - entry.group.position.y) * motion.yLerp;
          }
        });

        for (const e of edges) {
          const connected =
            e.from === focusId || e.to === focusId || (activeStep?.edgeFrom === e.from && activeStep?.nodeId === e.to);
          e.tubeMat.opacity = connected ? 0.96 : e.tone === 'muted' ? 0.22 : 0.38;

          if (graph.id === 'flows') {
            e.pulse.visible = false;
          } else {
            e.pulse.visible = connected || e.tone === 'accent';
            e.curve.getPoint((elapsed * e.speed + e.offset) % 1, e.pulse.position);
          }
        }

        if (flowSpec && activeStep) {
          const toNode = nodesById.get(activeStep.nodeId);
          const fromNode = activeStep.edgeFrom ? nodesById.get(activeStep.edgeFrom) : undefined;
          if (toNode && fromNode) {
            const eased = flowLocalT < 0.5 ? 2 * flowLocalT * flowLocalT : 1 - (-2 * flowLocalT + 2) ** 2 / 2;
            const mid = fromNode.group.position.clone().lerp(toNode.group.position, 0.5);
            mid.y += cfg.flow.curveLiftY;
            new THREE.QuadraticBezierCurve3(fromNode.group.position, mid, toNode.group.position).getPoint(
              eased,
              flowOrb.position,
            );
            flowOrb.visible = true;
          } else if (toNode) {
            flowOrb.position.copy(toNode.group.position);
            flowOrb.position.y += cfg.flow.standoffY;
            flowOrb.visible = true;
          }
          const orbColor = activeStep.tone === 'warn' ? palette.warn : palette.accentHover;
          flowOrbMat.color.setHex(orbColor);
          flowHaloMat.color.setHex(orbColor);
        }

        controls.update();
        renderer.render(scene, camera);
        updateProjectedLabels();
        rafId = requestAnimationFrame(renderFrame);
      };

      rafId = requestAnimationFrame(renderFrame);

      cleanupFns.push(() => {
        cancelAnimationFrame(rafId);
        controls.dispose();
        disposeSceneResources(geometries, materials);
        glowTex.dispose();
        renderer.dispose();
      });
    })();

    return () => {
      disposed = true;
      controlRef.current = null;
      for (const fn of cleanupFns) fn();
    };
  }, [graph, controlRef]);

  return (
    <div ref={hostRef} className="scene-canvas-wrap">
      <canvas
        ref={canvasRef}
        className="scene-canvas"
        role="img"
        aria-label={`Interactive 3D diagram: ${graph.title}. Hover or click nodes, drag to orbit, or use the node buttons below.`}
      />
      <div className="scene-labels" aria-hidden="true">
        {graph.nodes.map((node) => (
          <span
            key={node.id}
            ref={(el) => {
              if (el) labelsRef.current.set(node.id, el);
              else labelsRef.current.delete(node.id);
            }}
            className={`scene-node-tag scene-node-tag--${node.kind}`}
          >
            {node.shortLabel}
          </span>
        ))}
      </div>
    </div>
  );
}
