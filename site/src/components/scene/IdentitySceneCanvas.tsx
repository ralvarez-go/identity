import { useEffect, useRef } from 'react';
import type * as THREE_NS from 'three';

import { FLOW_SPECS, type FlowId, type SceneGraph } from '../../data/architecture3d';
import { buildNodeEntry, disposeSceneResources, type SceneNodeEntry, setGridAppearance } from './sceneGeometry';
import { colorForNodeKind, observeThemeChange, readScenePalette } from './sceneTheme';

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

    const testCtx =
      canvas.getContext('webgl2', { antialias: true, alpha: false }) ??
      canvas.getContext('webgl', { antialias: true, alpha: false });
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

      let palette = readScenePalette(THREE);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      renderer.setClearColor(palette.bg, 1);

      const scene = new THREE.Scene();
      scene.fog = new THREE.FogExp2(palette.bg, 0.042);

      const camera = new THREE.PerspectiveCamera(
        40,
        Math.max(host.clientWidth, 1) / Math.max(host.clientHeight, 1),
        0.1,
        80,
      );
      camera.position.set(graph.cameraPos[0], graph.cameraPos[1], graph.cameraPos[2]);

      const controls = new OrbitControls(camera, canvas);
      controls.target.set(graph.target[0], graph.target[1], graph.target[2]);
      controls.enableDamping = true;
      controls.dampingFactor = 0.06;
      controls.enablePan = false;
      controls.enableZoom = false;
      controls.minDistance = 4.2;
      controls.maxDistance = 18;
      controls.maxPolarAngle = Math.PI * 0.48;
      controls.minPolarAngle = 0.25;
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

      const ambient = new THREE.AmbientLight(0xffffff, palette.isDark ? 0.55 : 0.9);
      const keyLight = new THREE.DirectionalLight(0xffffff, palette.isDark ? 1.15 : 0.95);
      keyLight.position.set(8, 12, 7);
      const rimLight = new THREE.DirectionalLight(palette.accent, palette.isDark ? 0.9 : 0.45);
      rimLight.position.set(-8, 4, -8);
      scene.add(ambient, keyLight, rimLight);

      const gridHelper = new THREE.GridHelper(16, 16, palette.border, palette.border);
      gridHelper.position.y = graph.id === 'domains' ? -2.95 : -2.25;
      setGridAppearance(THREE, gridHelper.material, palette.isDark ? 0.34 : 0.36, palette.border);
      scene.add(gridHelper);

      const ringRadius = graph.id === 'adapters' ? 4.55 : graph.id === 'domains' ? 3.0 : 3.55;
      const ringGeo = new THREE.RingGeometry(ringRadius - 0.025, ringRadius + 0.025, 64);
      ringGeo.rotateX(-Math.PI / 2);
      const ringMat = new THREE.MeshBasicMaterial({
        color: palette.accent,
        transparent: true,
        opacity: palette.isDark ? 0.24 : 0.28,
        side: THREE.DoubleSide,
      });
      const floorRing = new THREE.Mesh(ringGeo, ringMat);
      floorRing.position.y = gridHelper.position.y + 0.02;
      scene.add(floorRing);

      const geometries: THREE_NS.BufferGeometry[] = [ringGeo];
      const materials: THREE_NS.Material[] = [ringMat];
      const pickables: THREE_NS.Object3D[] = [];
      const nodesById = new Map<string, SceneNodeEntry>();

      for (const node of graph.nodes) {
        const entry = buildNodeEntry(THREE, node, palette, geometries, materials, pickables);
        scene.add(entry.group);
        nodesById.set(node.id, entry);
      }

      interface EdgeEntry {
        from: string;
        to: string;
        tone: 'accent' | 'muted' | 'warn';
        curve: THREE_NS.QuadraticBezierCurve3;
        lineMat: THREE_NS.LineBasicMaterial;
        pulse: THREE_NS.Mesh;
        pulseMat: THREE_NS.MeshBasicMaterial;
        speed: number;
        offset: number;
      }

      const edges: EdgeEntry[] = [];
      const pulseGeo = new THREE.SphereGeometry(0.068, 12, 12);
      geometries.push(pulseGeo);

      graph.edges.forEach((edge, idx) => {
        const from = nodesById.get(edge.from);
        const to = nodesById.get(edge.to);
        if (!from || !to) return;

        const p0 = from.group.position.clone();
        const p2 = to.group.position.clone();
        const mid = p0.clone().lerp(p2, 0.5);
        mid.y += Math.min(0.45, p0.distanceTo(p2) * 0.08);

        const curve = new THREE.QuadraticBezierCurve3(p0, mid, p2);
        const lineGeo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(24));
        const tone = edge.tone ?? 'accent';
        const lineColor = tone === 'warn' ? palette.warn : tone === 'muted' ? palette.border : palette.accent;
        const lineMat = new THREE.LineBasicMaterial({
          color: lineColor,
          transparent: true,
          opacity: tone === 'muted' ? 0.38 : 0.62,
        });
        scene.add(new THREE.Line(lineGeo, lineMat));

        const pulseMat = new THREE.MeshBasicMaterial({
          color: tone === 'warn' ? palette.warn : palette.accentHover,
          transparent: true,
          opacity: 0.9,
        });
        const pulse = new THREE.Mesh(pulseGeo, pulseMat);
        scene.add(pulse);

        geometries.push(lineGeo);
        materials.push(lineMat, pulseMat);
        edges.push({
          from: edge.from,
          to: edge.to,
          tone,
          curve,
          lineMat,
          pulse,
          pulseMat,
          speed: 0.28 + (idx % 4) * 0.055,
          offset: (idx * 0.19) % 1,
        });
      });

      const flowOrbGeo = new THREE.SphereGeometry(0.135, 16, 16);
      const flowOrbMat = new THREE.MeshBasicMaterial({ color: palette.accentHover });
      const flowOrb = new THREE.Mesh(flowOrbGeo, flowOrbMat);
      flowOrb.visible = graph.id === 'flows';
      scene.add(flowOrb);
      geometries.push(flowOrbGeo);
      materials.push(flowOrbMat);

      cleanupFns.push(
        observeThemeChange(() => {
          palette = readScenePalette(THREE);
          renderer.setClearColor(palette.bg, 1);
          scene.fog = new THREE.FogExp2(palette.bg, 0.042);
          ambient.intensity = palette.isDark ? 0.55 : 0.9;
          keyLight.intensity = palette.isDark ? 1.15 : 0.95;
          rimLight.color.setHex(palette.accent);
          rimLight.intensity = palette.isDark ? 0.9 : 0.45;
          setGridAppearance(THREE, gridHelper.material, palette.isDark ? 0.34 : 0.36, palette.border);
          ringMat.color.setHex(palette.accent);
          ringMat.opacity = palette.isDark ? 0.24 : 0.28;
          flowOrbMat.color.setHex(palette.accentHover);

          for (const entry of nodesById.values()) {
            const c = colorForNodeKind(entry.kind, palette);
            entry.bodyMat.color.setHex(palette.surface);
            entry.bodyMat.emissive.setHex(c);
            entry.edgeMat.color.setHex(c);
            if (entry.bracketMat) {
              entry.bracketMat.color.setHex(palette.strong);
              entry.bracketMat.emissive.setHex(palette.strong);
              entry.bracketMat.emissiveIntensity = palette.isDark ? 0.12 : 0.02;
            }
            if (entry.coreSphere) {
              const coreMat = entry.coreSphere.material as THREE_NS.MeshStandardMaterial;
              coreMat.color.setHex(palette.accent);
              coreMat.emissive.setHex(palette.accent);
              coreMat.emissiveIntensity = palette.isDark ? 0.55 : 0.22;
            }
          }
          for (const e of edges) {
            e.lineMat.color.setHex(
              e.tone === 'warn' ? palette.warn : e.tone === 'muted' ? palette.border : palette.accent,
            );
            e.pulseMat.color.setHex(e.tone === 'warn' ? palette.warn : palette.accentHover);
          }
          renderer.render(scene, camera);
        }),
      );

      const raycaster = new THREE.Raycaster();
      const pointer = new THREE.Vector2();
      let downX = 0;
      let downY = 0;

      const onPointerDown = (e: PointerEvent) => {
        downX = e.clientX;
        downY = e.clientY;
      };
      const onPointerUp = (e: PointerEvent) => {
        if (Math.hypot(e.clientX - downX, e.clientY - downY) > 6) return;
        const rect = canvas.getBoundingClientRect();
        pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
        pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
        raycaster.setFromCamera(pointer, camera);
        const hits = raycaster.intersectObjects(pickables, false);
        const hitId = hits[0]?.object?.userData?.nodeId;
        if (typeof hitId === 'string') onSelectRef.current(hitId);
      };
      canvas.addEventListener('pointerdown', onPointerDown);
      canvas.addEventListener('pointerup', onPointerUp);
      cleanupFns.push(() => {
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

        nodesById.forEach((entry, id) => {
          const el = labelsRef.current.get(id);
          if (!el) return;
          projVec.set(
            entry.group.position.x,
            entry.group.position.y + (entry.kind === 'core' ? 0.56 : 0.42),
            entry.group.position.z,
          );
          projVec.project(camera);
          const visible = projVec.z >= -1 && projVec.z <= 1;
          const x = (projVec.x * 0.5 + 0.5) * w;
          const y = (-projVec.y * 0.5 + 0.5) * h;
          el.style.transform = `translate3d(${x.toFixed(1)}px, ${y.toFixed(1)}px, 0) translate(-50%, -100%)`;
          el.style.opacity = visible ? '1' : '0';
          el.classList.toggle('is-active', id === activeId || id === stepId);
        });
      };

      const renderFrame = (now: number) => {
        const dt = Math.min((now - lastTime) / 1000, 0.05);
        lastTime = now;

        const isActive = playingRef.current && inView && docVisible;
        if (isActive) elapsed += dt;

        const selected = selectedRef.current;
        const flowSpec = graph.id === 'flows' ? FLOW_SPECS[flowIdRef.current] : null;
        let flowStepIdx = 0;
        let flowLocalT = 0;
        if (flowSpec) {
          const stepDur = 1.65;
          const totalCycle = flowSpec.steps.length * stepDur;
          const cyclePos = elapsed % totalCycle;
          flowStepIdx = Math.floor(cyclePos / stepDur);
          flowLocalT = (cyclePos % stepDur) / stepDur;
          if (flowStepIdx !== lastReportedStep) {
            lastReportedStep = flowStepIdx;
            onFlowStepRef.current(flowStepIdx);
          }
        }
        const activeStep = flowSpec ? flowSpec.steps[flowStepIdx] : null;

        nodesById.forEach((entry, id) => {
          const isSelected = id === selected || activeStep?.nodeId === id;
          const targetIntensity = isSelected ? 0.62 : entry.kind === 'core' ? 0.24 : 0.06;
          entry.bodyMat.emissiveIntensity += (targetIntensity - entry.bodyMat.emissiveIntensity) * 0.14;
          entry.edgeMat.opacity +=
            ((isSelected ? 1 : entry.kind === 'core' ? 0.92 : 0.45) - entry.edgeMat.opacity) * 0.14;

          if (entry.innerGroup) {
            entry.innerGroup.rotation.y = elapsed * 0.45;
            entry.innerGroup.position.y = Math.sin(elapsed * 1.4) * 0.055;
          } else if (entry.kind !== 'db' && isActive) {
            entry.group.position.y = entry.baseY + Math.sin(elapsed * 1.1 + entry.group.position.x * 0.8) * 0.032;
          }
        });

        for (const e of edges) {
          const connected =
            e.from === selected ||
            e.to === selected ||
            (activeStep?.edgeFrom === e.from && activeStep?.nodeId === e.to);
          e.lineMat.opacity = connected ? 0.95 : e.tone === 'muted' ? 0.26 : 0.44;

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
            mid.y += 0.42;
            new THREE.QuadraticBezierCurve3(fromNode.group.position, mid, toNode.group.position).getPoint(
              eased,
              flowOrb.position,
            );
            flowOrb.visible = true;
          } else if (toNode) {
            flowOrb.position.copy(toNode.group.position);
            flowOrb.position.y += 0.52;
            flowOrb.visible = true;
          }
          flowOrbMat.color.setHex(activeStep.tone === 'warn' ? palette.warn : palette.accentHover);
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
        aria-label={`Interactive 3D diagram: ${graph.title}. Use the node buttons below for keyboard navigation.`}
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
