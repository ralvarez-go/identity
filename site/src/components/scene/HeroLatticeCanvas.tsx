import { useEffect, useRef } from 'react';
import type * as THREE_NS from 'three';

import { HERO_SLICE_LABELS, HERO_WARN_SLICE } from '../../data/visuals';
import { HERO_BRACKET_CONFIG, HERO_SCENE_CONFIG, MAX_FRAME_DT, MAX_PIXEL_RATIO } from './sceneConfig';
import {
  acquireWebGLContext,
  buildLatticeBracketGroup,
  buildReticleTicksGeometry,
  createGlowSprite,
  disposeSceneResources,
  glowBlending,
} from './sceneGeometry';
import { createGlowTexture, observeThemeChange, readScenePalette } from './sceneTheme';

export function HeroLatticeCanvas({ onUnavailable }: { onUnavailable: () => void }) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const labelsRef = useRef<Map<string, HTMLSpanElement>>(new Map());
  const onUnavailableRef = useRef(onUnavailable);
  onUnavailableRef.current = onUnavailable;

  useEffect(() => {
    const host = hostRef.current;
    const canvas = canvasRef.current;
    if (!host || !canvas) return;

    const testCtx = acquireWebGLContext(canvas, true);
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
      if (disposed) return;

      let renderer: THREE_NS.WebGLRenderer;
      try {
        renderer = new THREE.WebGLRenderer({
          canvas,
          context: testCtx as WebGLRenderingContext,
          antialias: true,
          alpha: true,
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

      const cfg = HERO_SCENE_CONFIG;
      let palette = readScenePalette(THREE);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, MAX_PIXEL_RATIO));
      renderer.setClearColor(0x000000, 0);

      const scene = new THREE.Scene();
      const camera = new THREE.PerspectiveCamera(
        cfg.fov,
        Math.max(host.clientWidth, 1) / Math.max(host.clientHeight, 1),
        cfg.near,
        cfg.far,
      );
      camera.position.set(cfg.cameraPos[0], cfg.cameraPos[1], cfg.cameraPos[2]);
      camera.lookAt(0, 0, 0);

      const geometries: THREE_NS.BufferGeometry[] = [];
      const materials: THREE_NS.Material[] = [];
      const textures: THREE_NS.Texture[] = [];

      const glowTex = createGlowTexture(THREE);
      textures.push(glowTex);

      const initialLights = palette.isDark ? cfg.lightIntensity.dark : cfg.lightIntensity.light;
      const ambient = new THREE.AmbientLight(0xffffff, initialLights.ambient);
      const keyLight = new THREE.DirectionalLight(0xffffff, initialLights.key);
      keyLight.position.set(5, 7, 6);
      const fillLight = new THREE.DirectionalLight(palette.accentHover, initialLights.fill);
      fillLight.position.set(-6, -2, 4);
      const rimLight = new THREE.DirectionalLight(palette.accent, initialLights.rim);
      rimLight.position.set(0, -5, -6);
      scene.add(ambient, keyLight, fillLight, rimLight);

      const root = new THREE.Group();
      scene.add(root);

      const { sprite: coreHalo, material: coreHaloMat } = createGlowSprite(
        THREE,
        glowTex,
        palette.accent,
        palette.isDark ? cfg.halo.darkOpacity : cfg.halo.lightOpacity,
        cfg.halo.baseScale,
        palette.isDark,
      );
      root.add(coreHalo);
      materials.push(coreHaloMat);

      // Central crystalline prism core (outer glass octahedron + inner solid core + wireframe cage)
      const crystalGroup = new THREE.Group();
      root.add(crystalGroup);

      const outerCrystalGeo = new THREE.OctahedronGeometry(cfg.crystal.outerRadius, 0);
      const outerCrystalMat = new THREE.MeshPhysicalMaterial({
        color: palette.accent,
        emissive: palette.accent,
        emissiveIntensity: palette.isDark ? cfg.crystal.darkEmissive : cfg.crystal.lightEmissive,
        roughness: 0.14,
        metalness: palette.isDark ? 0.25 : 0.08,
        transparent: true,
        opacity: palette.isDark ? cfg.crystal.darkOpacity : cfg.crystal.lightOpacity,
        clearcoat: 1,
        clearcoatRoughness: 0.1,
      });
      const outerCrystal = new THREE.Mesh(outerCrystalGeo, outerCrystalMat);
      crystalGroup.add(outerCrystal);

      const crystalEdgeGeo = new THREE.EdgesGeometry(outerCrystalGeo, 12);
      const crystalEdgeMat = new THREE.LineBasicMaterial({
        color: palette.accentHover,
        transparent: true,
        opacity: palette.isDark ? 0.95 : 0.85,
      });
      outerCrystal.add(new THREE.LineSegments(crystalEdgeGeo, crystalEdgeMat));

      const innerCoreGeo = new THREE.OctahedronGeometry(cfg.crystal.innerRadius, 0);
      const innerCoreMat = new THREE.MeshStandardMaterial({
        color: palette.accentHover,
        emissive: palette.accent,
        emissiveIntensity: palette.isDark ? cfg.crystal.innerDarkEmissive : cfg.crystal.innerLightEmissive,
        roughness: 0.18,
        metalness: 0.55,
      });
      const innerCore = new THREE.Mesh(innerCoreGeo, innerCoreMat);
      crystalGroup.add(innerCore);

      const cageGeo = new THREE.IcosahedronGeometry(cfg.crystal.cageRadius, 0);
      const cageEdgeGeo = new THREE.EdgesGeometry(cageGeo, 10);
      const cageEdgeMat = new THREE.LineBasicMaterial({
        color: palette.accent,
        transparent: true,
        opacity: palette.isDark ? cfg.crystal.cageDarkOpacity : cfg.crystal.cageLightOpacity,
      });
      const cage = new THREE.LineSegments(cageEdgeGeo, cageEdgeMat);
      crystalGroup.add(cage);

      geometries.push(outerCrystalGeo, crystalEdgeGeo, innerCoreGeo, cageGeo, cageEdgeGeo);
      materials.push(outerCrystalMat, crystalEdgeMat, innerCoreMat, cageEdgeMat);

      // 4 lattice-gate precision corner brackets framing the core in 3D space
      const bracketMat = new THREE.MeshStandardMaterial({
        color: palette.strong,
        emissive: palette.strong,
        emissiveIntensity: palette.isDark ? 0.08 : 0.01,
        roughness: 0.28,
        metalness: palette.isDark ? 0.65 : 0.22,
      });
      const bracketEdgeMat = new THREE.LineBasicMaterial({
        color: palette.accentHover,
        transparent: true,
        opacity: palette.isDark ? 0.45 : 0.28,
      });
      const builtBrackets = buildLatticeBracketGroup(THREE, HERO_BRACKET_CONFIG, bracketMat, {
        edgeMaterial: bracketEdgeMat,
      });
      builtBrackets.group.rotation.x = Math.PI * 0.5;
      root.add(builtBrackets.group);
      geometries.push(...builtBrackets.geometries);
      materials.push(bracketMat, bracketEdgeMat);

      // Three tilted optical calibration rings with tick reticles
      const ringPrimaryGeo = new THREE.TorusGeometry(cfg.rings.primaryRadius, cfg.rings.primaryTube, 12, 128);
      const ringPrimaryMat = new THREE.MeshBasicMaterial({
        color: palette.accent,
        transparent: true,
        opacity: palette.isDark ? 0.55 : 0.45,
      });
      const ringPrimary = new THREE.Group();
      ringPrimary.rotation.set(Math.PI * 0.37, 0.22, 0.12);
      ringPrimary.add(new THREE.Mesh(ringPrimaryGeo, ringPrimaryMat));

      const ticksGeo = buildReticleTicksGeometry(
        THREE,
        cfg.rings.primaryRadius,
        cfg.rings.primaryTickCount,
        cfg.rings.primaryTickMajorEvery,
      );
      const ticksMat = new THREE.LineBasicMaterial({
        color: palette.accentHover,
        transparent: true,
        opacity: palette.isDark ? 0.42 : 0.34,
      });
      ringPrimary.add(new THREE.LineSegments(ticksGeo, ticksMat));
      root.add(ringPrimary);

      const ringSecondaryGeo = new THREE.TorusGeometry(cfg.rings.secondaryRadius, cfg.rings.secondaryTube, 10, 128);
      const ringSecondaryMat = new THREE.MeshBasicMaterial({
        color: palette.border,
        transparent: true,
        opacity: palette.isDark ? 0.55 : 0.5,
      });
      const ringSecondary = new THREE.Group();
      ringSecondary.rotation.set(Math.PI * 0.56, -0.45, 0.2);
      ringSecondary.add(new THREE.Mesh(ringSecondaryGeo, ringSecondaryMat));
      root.add(ringSecondary);

      const ringWarnGeo = new THREE.TorusGeometry(cfg.rings.warnRadius, cfg.rings.warnTube, 10, 96);
      const ringWarnMat = new THREE.MeshBasicMaterial({
        color: palette.warn,
        transparent: true,
        opacity: palette.isDark ? 0.48 : 0.42,
      });
      const ringWarn = new THREE.Mesh(ringWarnGeo, ringWarnMat);
      ringWarn.rotation.set(cfg.rings.warnRotation[0], cfg.rings.warnRotation[1], cfg.rings.warnRotation[2]);
      root.add(ringWarn);

      geometries.push(ringPrimaryGeo, ticksGeo, ringSecondaryGeo, ringWarnGeo);
      materials.push(ringPrimaryMat, ticksMat, ringSecondaryMat, ringWarnMat);

      // Orbiting vertical-slice nodes with tether beams + animated signal beads
      const satGeo = new THREE.BoxGeometry(cfg.satellites.boxSize, cfg.satellites.boxSize, cfg.satellites.boxSize);
      const satEdgeGeo = new THREE.EdgesGeometry(satGeo, 18);
      const beadGeo = new THREE.SphereGeometry(cfg.satellites.beadRadius, 10, 10);
      geometries.push(satGeo, satEdgeGeo, beadGeo);

      interface Satellite {
        label: string;
        angle: number;
        radius: number;
        yOffset: number;
        mesh: THREE_NS.Mesh;
        mat: THREE_NS.MeshStandardMaterial;
        edgeMat: THREE_NS.LineBasicMaterial;
        lineGeo: THREE_NS.BufferGeometry;
        lineMat: THREE_NS.LineBasicMaterial;
        bead: THREE_NS.Mesh;
        beadMat: THREE_NS.MeshBasicMaterial;
        isWarn: boolean;
        speed: number;
        phase: number;
      }

      const satellites: Satellite[] = HERO_SLICE_LABELS.map((label, idx) => {
        const isWarn = label === HERO_WARN_SLICE;
        const tint = isWarn ? palette.warn : palette.accent;
        const mat = new THREE.MeshStandardMaterial({
          color: palette.surface,
          emissive: tint,
          emissiveIntensity: palette.isDark ? 0.55 : 0.2,
          roughness: 0.28,
          metalness: 0.35,
        });
        const edgeMat = new THREE.LineBasicMaterial({
          color: isWarn ? palette.warn : palette.accentHover,
          transparent: true,
          opacity: 0.95,
        });
        const mesh = new THREE.Mesh(satGeo, mat);
        mesh.add(new THREE.LineSegments(satEdgeGeo, edgeMat));
        root.add(mesh);

        const lineGeo = new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(), new THREE.Vector3()]);
        const lineMat = new THREE.LineBasicMaterial({
          color: tint,
          transparent: true,
          opacity: palette.isDark ? 0.35 : 0.28,
        });
        root.add(new THREE.Line(lineGeo, lineMat));

        const beadMat = new THREE.MeshBasicMaterial({
          color: isWarn ? palette.warn : palette.accentHover,
        });
        const bead = new THREE.Mesh(beadGeo, beadMat);
        root.add(bead);

        materials.push(mat, edgeMat, lineMat, beadMat);
        return {
          label,
          angle: (idx / HERO_SLICE_LABELS.length) * Math.PI * 2,
          radius: cfg.satellites.orbitRadius,
          yOffset: (idx % 2 === 0 ? 1 : -1) * cfg.satellites.yOffset,
          mesh,
          mat,
          edgeMat,
          lineGeo,
          lineMat,
          bead,
          beadMat,
          isWarn,
          speed: cfg.satellites.baseFlowSpeed + (idx % 3) * cfg.satellites.flowSpeedStep,
          phase: (idx * cfg.satellites.phaseStep) % 1,
        };
      });

      // Deterministic Fibonacci sphere-shell cryptographic particle lattice
      const pCfg = cfg.particles;
      const positions = new Float32Array(pCfg.count * 3);
      for (let i = 0; i < pCfg.count; i++) {
        const t = (i + 0.5) / pCfg.count;
        const phi = Math.acos(1 - 2 * t);
        const theta = Math.PI * (1 + Math.sqrt(5)) * i;
        const r = pCfg.baseRadius + ((i * 37) % pCfg.radiusMod) * pCfg.radiusStep;
        positions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
        positions[i * 3 + 1] = r * Math.cos(phi) * pCfg.ySquash;
        positions[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);
      }
      const particleGeo = new THREE.BufferGeometry();
      particleGeo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
      const particleMat = new THREE.PointsMaterial({
        map: glowTex,
        color: palette.accentHover,
        size: palette.isDark ? pCfg.darkSize : pCfg.lightSize,
        transparent: true,
        opacity: palette.isDark ? pCfg.darkOpacity : pCfg.lightOpacity,
        blending: glowBlending(THREE, palette.isDark),
        depthWrite: false,
      });
      const particles = new THREE.Points(particleGeo, particleMat);
      root.add(particles);
      geometries.push(particleGeo);
      materials.push(particleMat);

      cleanupFns.push(
        observeThemeChange(() => {
          palette = readScenePalette(THREE);
          const lights = palette.isDark ? cfg.lightIntensity.dark : cfg.lightIntensity.light;
          const blending = glowBlending(THREE, palette.isDark);
          ambient.intensity = lights.ambient;
          keyLight.intensity = lights.key;
          fillLight.color.setHex(palette.accentHover);
          fillLight.intensity = lights.fill;
          rimLight.color.setHex(palette.accent);
          rimLight.intensity = lights.rim;
          coreHaloMat.color.setHex(palette.accent);
          coreHaloMat.opacity = palette.isDark ? cfg.halo.darkOpacity : cfg.halo.lightOpacity;
          coreHaloMat.blending = blending;
          outerCrystalMat.color.setHex(palette.accent);
          outerCrystalMat.emissive.setHex(palette.accent);
          outerCrystalMat.emissiveIntensity = palette.isDark ? cfg.crystal.darkEmissive : cfg.crystal.lightEmissive;
          outerCrystalMat.opacity = palette.isDark ? cfg.crystal.darkOpacity : cfg.crystal.lightOpacity;
          crystalEdgeMat.color.setHex(palette.accentHover);
          innerCoreMat.color.setHex(palette.accentHover);
          innerCoreMat.emissive.setHex(palette.accent);
          innerCoreMat.emissiveIntensity = palette.isDark
            ? cfg.crystal.innerDarkEmissive
            : cfg.crystal.innerLightEmissive;
          cageEdgeMat.color.setHex(palette.accent);
          cageEdgeMat.opacity = palette.isDark ? cfg.crystal.cageDarkOpacity : cfg.crystal.cageLightOpacity;
          bracketMat.color.setHex(palette.strong);
          bracketMat.emissive.setHex(palette.strong);
          bracketMat.emissiveIntensity = palette.isDark ? 0.08 : 0.01;
          bracketEdgeMat.color.setHex(palette.accentHover);
          ringPrimaryMat.color.setHex(palette.accent);
          ticksMat.color.setHex(palette.accentHover);
          ringSecondaryMat.color.setHex(palette.border);
          ringWarnMat.color.setHex(palette.warn);
          particleMat.color.setHex(palette.accentHover);
          particleMat.size = palette.isDark ? pCfg.darkSize : pCfg.lightSize;
          particleMat.opacity = palette.isDark ? pCfg.darkOpacity : pCfg.lightOpacity;
          particleMat.blending = blending;
          for (const sat of satellites) {
            const tint = sat.isWarn ? palette.warn : palette.accent;
            sat.mat.color.setHex(palette.surface);
            sat.mat.emissive.setHex(tint);
            sat.mat.emissiveIntensity = palette.isDark ? 0.55 : 0.2;
            sat.edgeMat.color.setHex(sat.isWarn ? palette.warn : palette.accentHover);
            sat.lineMat.color.setHex(tint);
            sat.beadMat.color.setHex(sat.isWarn ? palette.warn : palette.accentHover);
          }
          renderer.render(scene, camera);
        }),
      );

      let targetX = 0;
      let targetY = 0;
      let curX = 0;
      let curY = 0;
      const heroEl = host.closest('.hero') ?? host;
      const onPointerMove = (e: Event) => {
        const pe = e as PointerEvent;
        const rect = heroEl.getBoundingClientRect();
        targetX = ((pe.clientX - rect.left) / Math.max(rect.width, 1)) * 2 - 1;
        targetY = ((pe.clientY - rect.top) / Math.max(rect.height, 1)) * 2 - 1;
      };
      const onPointerLeave = () => {
        targetX = 0;
        targetY = 0;
      };
      heroEl.addEventListener('pointermove', onPointerMove, { passive: true });
      heroEl.addEventListener('pointerleave', onPointerLeave, { passive: true });
      cleanupFns.push(() => {
        heroEl.removeEventListener('pointermove', onPointerMove);
        heroEl.removeEventListener('pointerleave', onPointerLeave);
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
        { threshold: 0.02 },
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
      const proj = new THREE.Vector3();
      const originVec = new THREE.Vector3(0, 0, 0);

      const renderFrame = (now: number) => {
        const dt = Math.min((now - lastTime) / 1000, MAX_FRAME_DT);
        lastTime = now;

        if (inView && docVisible) {
          elapsed += dt;
          curX += (targetX - curX) * cfg.parallax.lerp;
          curY += (targetY - curY) * cfg.parallax.lerp;

          root.rotation.y = curX * cfg.parallax.rotY + Math.sin(elapsed * 0.18) * 0.08;
          root.rotation.x = curY * cfg.parallax.rotX + Math.cos(elapsed * 0.16) * 0.04;

          crystalGroup.rotation.y = elapsed * 0.36;
          crystalGroup.rotation.x = Math.sin(elapsed * 0.42) * 0.22;
          crystalGroup.position.y = Math.sin(elapsed * 1.1) * 0.09;

          const haloScale = cfg.halo.baseScale + Math.sin(elapsed * cfg.halo.pulseSpeed) * cfg.halo.pulseAmp;
          coreHalo.scale.set(haloScale, haloScale, 1);

          innerCore.rotation.y = -elapsed * 0.85;
          innerCore.rotation.z = elapsed * 0.55;
          cage.rotation.y = -elapsed * 0.24;
          cage.rotation.x = elapsed * 0.19;

          builtBrackets.group.rotation.z = Math.sin(elapsed * 0.35) * 0.08;
          ringPrimary.rotation.z = elapsed * 0.14;
          ringSecondary.rotation.z = -elapsed * 0.09;
          ringWarn.rotation.z = elapsed * 0.21;
          particles.rotation.y = elapsed * 0.045;
          particles.rotation.x = Math.sin(elapsed * 0.08) * 0.06;

          const w = host.clientWidth;
          const h = host.clientHeight;

          for (const sat of satellites) {
            const a = sat.angle + elapsed * cfg.satellites.orbitSpeed;
            const r = sat.radius + Math.sin(elapsed * 0.9 + sat.angle) * 0.08;
            sat.mesh.position.set(
              Math.cos(a) * r,
              sat.yOffset + Math.sin(elapsed * 1.3 + sat.angle * 2) * 0.16,
              Math.sin(a) * r * cfg.satellites.zSquash,
            );
            sat.mesh.rotation.x = elapsed * 0.65 + sat.angle;
            sat.mesh.rotation.y = elapsed * 0.8 + sat.angle;

            const linePositions = sat.lineGeo.attributes.position as THREE_NS.BufferAttribute;
            linePositions.setXYZ(0, 0, crystalGroup.position.y, 0);
            linePositions.setXYZ(1, sat.mesh.position.x, sat.mesh.position.y, sat.mesh.position.z);
            linePositions.needsUpdate = true;

            const flowT = 1 - ((elapsed * sat.speed + sat.phase) % 1);
            sat.bead.position.lerpVectors(originVec, sat.mesh.position, flowT);
            sat.bead.position.y += crystalGroup.position.y * (1 - flowT);

            const el = labelsRef.current.get(sat.label);
            if (el && w > 0 && h > 0) {
              proj.copy(sat.mesh.position);
              proj.y += cfg.satellites.labelYOffset;
              proj.applyMatrix4(root.matrixWorld);
              const depthFade = THREE.MathUtils.clamp(
                (proj.z + cfg.satellites.depthBias) / cfg.satellites.depthRange,
                cfg.satellites.minDepthOpacity,
                1,
              );
              proj.project(camera);
              const x = (proj.x * 0.5 + 0.5) * w;
              const y = (-proj.y * 0.5 + 0.5) * h;
              el.style.transform = `translate3d(${x.toFixed(1)}px, ${y.toFixed(1)}px, 0) translate(-50%, -100%)`;
              el.style.opacity = depthFade.toFixed(2);
            }
          }

          renderer.render(scene, camera);
        }

        rafId = requestAnimationFrame(renderFrame);
      };

      rafId = requestAnimationFrame(renderFrame);

      cleanupFns.push(() => {
        cancelAnimationFrame(rafId);
        disposeSceneResources(geometries, materials);
        for (const t of textures) t.dispose();
        renderer.dispose();
      });
    })();

    return () => {
      disposed = true;
      for (const fn of cleanupFns) fn();
    };
  }, []);

  return (
    <div ref={hostRef} className="hero-lattice__canvas-wrap">
      <canvas
        ref={canvasRef}
        className="hero-lattice__canvas"
        role="img"
        aria-label="Interactive 3D lattice-gate optical core surrounded by six vertical slice satellites"
      />
      <div className="hero-lattice__labels" aria-hidden="true">
        {HERO_SLICE_LABELS.map((label) => (
          <span
            key={label}
            ref={(el) => {
              if (el) labelsRef.current.set(label, el);
              else labelsRef.current.delete(label);
            }}
            className={`hero-lattice__tag${label === HERO_WARN_SLICE ? ' hero-lattice__tag--warn' : ''}`}
          >
            {label}
          </span>
        ))}
      </div>
    </div>
  );
}
