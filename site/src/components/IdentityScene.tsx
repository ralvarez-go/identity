import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';

import {
  FLOW_SPECS,
  type FlowId,
  SCENE_GRAPHS,
  SCENE_TABS,
  type SceneMode,
  type SceneNode,
} from '../data/architecture3d';
import { BrandMark } from './BrandMark';
import { HexSvgFallback } from './scene/HexSvgFallback';
import type { SceneCanvasHandle } from './scene/IdentitySceneCanvas';
import { SceneInspector } from './scene/SceneInspector';
import { TabBar } from './TabBar';

const IdentitySceneCanvas = lazy(() =>
  import('./scene/IdentitySceneCanvas').then((mod) => ({ default: mod.IdentitySceneCanvas })),
);

const FLOW_IDS: FlowId[] = ['login-2fa', 'refresh-reuse', 'host-rls'];

export function IdentityScene({ initialMode = 'domains' }: { initialMode?: SceneMode }) {
  const [mode, setMode] = useState<SceneMode>(initialMode);
  const [flowId, setFlowId] = useState<FlowId>('login-2fa');
  const [stepIndex, setStepIndex] = useState(0);
  const [mounted, setMounted] = useState(false);
  const [webglOk, setWebglOk] = useState(true);
  const [playing, setPlaying] = useState(false);
  const controlRef = useRef<SceneCanvasHandle | null>(null);

  const graph = SCENE_GRAPHS[mode];
  const [selectedId, setSelectedId] = useState<string>(graph.nodes[0]?.id ?? 'identity');

  useEffect(() => {
    setMounted(true);
    const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (!prefersReduced) setPlaying(true);
  }, []);

  useEffect(() => {
    const first = SCENE_GRAPHS[mode].nodes[0];
    if (first) setSelectedId(first.id);
    setStepIndex(0);
  }, [mode]);

  const handleUnavailable = useCallback(() => setWebglOk(false), []);
  const handleFlowStep = useCallback((idx: number) => setStepIndex(idx), []);

  const flowSpec = FLOW_SPECS[flowId];
  const activeStep = mode === 'flows' ? (flowSpec.steps[stepIndex] ?? flowSpec.steps[0]) : null;

  const selectedNode: SceneNode | undefined = useMemo(() => {
    const lookupId = mode === 'flows' && activeStep ? activeStep.nodeId : selectedId;
    return graph.nodes.find((n) => n.id === lookupId) ?? graph.nodes[0];
  }, [graph.nodes, mode, activeStep, selectedId]);

  const activeNodeId = selectedNode?.id ?? '';

  const connections = useMemo(() => {
    const inbound = graph.edges.filter((e) => e.to === activeNodeId).map((e) => e.from);
    const outbound = graph.edges.filter((e) => e.from === activeNodeId).map((e) => e.to);
    return { inbound, outbound };
  }, [graph.edges, activeNodeId]);

  useEffect(() => {
    if (mode !== 'flows' || !playing || (mounted && webglOk)) return;
    const timer = window.setInterval(() => {
      setStepIndex((prev) => (prev + 1) % flowSpec.steps.length);
    }, 1800);
    return () => window.clearInterval(timer);
  }, [mode, playing, mounted, webglOk, flowSpec.steps.length]);

  const svgFallback = (
    <HexSvgFallback
      graph={graph}
      selectedId={activeNodeId}
      activeFlowId={flowId}
      activeStepIndex={stepIndex}
      onSelect={setSelectedId}
    />
  );

  return (
    <div className="scene-shell">
      <div className="scene-shell__bar">
        <TabBar
          items={SCENE_TABS}
          activeId={mode}
          onSelect={setMode}
          ariaLabel="Architecture explorer views"
          idPrefix="scene"
          layoutId="scene-tab-indicator"
          listClassName="scene-tabs"
          tabClassName="scene-tab"
          activeTabClassName="scene-tab--active"
        />

        <fieldset className="scene-controls">
          <legend className="sr-only">Viewport controls</legend>
          <button type="button" className="scene-ctrl-btn" onClick={() => setPlaying((p) => !p)}>
            {playing ? 'Pause' : 'Play'}
          </button>
          {mounted && webglOk && (
            <>
              <button
                type="button"
                className="scene-ctrl-btn"
                aria-label="Zoom in"
                onClick={() => controlRef.current?.zoom(0.84)}
              >
                +
              </button>
              <button
                type="button"
                className="scene-ctrl-btn"
                aria-label="Zoom out"
                onClick={() => controlRef.current?.zoom(1.2)}
              >
                −
              </button>
              <button type="button" className="scene-ctrl-btn" onClick={() => controlRef.current?.resetView()}>
                Reset
              </button>
            </>
          )}
        </fieldset>
      </div>

      {mode === 'flows' && (
        <div className="scene-flow-bar">
          <span className="scene-flow-bar__label">Journey</span>
          <div className="scene-flow-pills">
            {FLOW_IDS.map((id) => {
              const spec = FLOW_SPECS[id];
              const active = flowId === id;
              return (
                <button
                  key={id}
                  type="button"
                  aria-pressed={active}
                  className={`filter-chip${active ? ' filter-chip--active' : ''}`}
                  onClick={() => {
                    setFlowId(id);
                    setStepIndex(0);
                  }}
                >
                  {spec.label}
                </button>
              );
            })}
          </div>
        </div>
      )}

      <div
        className="scene-shell__body"
        role="tabpanel"
        id={`scene-panel-${mode}`}
        aria-labelledby={`scene-tab-${mode}`}
      >
        <div className="scene-viewport">
          <div className="scene-viewport__badge" aria-hidden="true">
            <BrandMark size="sm" variant="bare" />
            <span>{mounted && webglOk ? 'Drag to orbit' : 'Isometric blueprint'}</span>
          </div>

          {mounted && webglOk ? (
            <Suspense fallback={svgFallback}>
              <IdentitySceneCanvas
                graph={graph}
                selectedId={activeNodeId}
                activeFlowId={flowId}
                activeStepNodeId={activeStep?.nodeId}
                playing={playing}
                onSelect={setSelectedId}
                onFlowStep={handleFlowStep}
                onUnavailable={handleUnavailable}
                controlRef={controlRef}
              />
            </Suspense>
          ) : (
            svgFallback
          )}

          <div className="scene-legend" aria-hidden="true">
            <span className="scene-legend__item">
              <i className="scene-legend__swatch scene-legend__swatch--accent" />
              Core / slice / adapter
            </span>
            <span className="scene-legend__item">
              <i className="scene-legend__swatch scene-legend__swatch--warn" />
              Crypto / RLS / policy
            </span>
            <span className="scene-legend__item">
              <i className="scene-legend__swatch scene-legend__swatch--muted" />
              Leaf / contract
            </span>
          </div>
        </div>

        {selectedNode && (
          <SceneInspector
            mode={mode}
            selectedNode={selectedNode}
            flowSpec={flowSpec}
            stepIndex={stepIndex}
            connections={connections}
            onSelectNode={setSelectedId}
            onSelectStep={(idx, nodeId) => {
              setStepIndex(idx);
              setSelectedId(nodeId);
            }}
          />
        )}
      </div>

      <fieldset className="scene-chips">
        <legend className="sr-only">Select architecture node</legend>
        {graph.nodes.map((node) => {
          const active = node.id === activeNodeId;
          return (
            <button
              key={node.id}
              type="button"
              aria-pressed={active}
              className={`arch-chip${active ? ' arch-chip--active' : ''}`}
              onClick={() => {
                setSelectedId(node.id);
                if (mode === 'flows') {
                  const idx = flowSpec.steps.findIndex((s) => s.nodeId === node.id);
                  if (idx >= 0) setStepIndex(idx);
                }
              }}
            >
              {node.shortLabel}
            </button>
          );
        })}
      </fieldset>
    </div>
  );
}
