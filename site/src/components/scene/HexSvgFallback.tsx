import { FLOW_SPECS, type FlowId, type SceneGraph, type SceneNode } from '../../data/architecture3d';
import { DIAMOND_CORE_POINTS, GATE_BRACKET_PATHS } from '../BrandMark';

function projectIso(pos: readonly [number, number, number]): [number, number] {
  const [x, y, z] = pos;
  const isoX = (x - z) * 44 + 380;
  const isoY = (x + z) * 20 - y * 48 + 215;
  return [isoX, isoY];
}

export function HexSvgFallback({
  graph,
  selectedId,
  activeFlowId,
  activeStepIndex,
  onSelect,
}: {
  graph: SceneGraph;
  selectedId: string;
  activeFlowId: FlowId;
  activeStepIndex: number;
  onSelect: (id: string) => void;
}) {
  const nodeMap = new Map<string, SceneNode>(graph.nodes.map((n) => [n.id, n]));
  const flow = graph.id === 'flows' ? FLOW_SPECS[activeFlowId] : null;
  const activeStep = flow ? flow.steps[activeStepIndex] : null;

  return (
    <svg className="scene-fallback" viewBox="0 0 760 430" role="img" aria-label={`${graph.title} architecture diagram`}>
      <defs>
        <pattern id="scene-grid" width="32" height="32" patternUnits="userSpaceOnUse">
          <circle cx="16" cy="16" r="1" className="scene-fallback__dot" />
        </pattern>
      </defs>

      <rect width="760" height="430" fill="url(#scene-grid)" />

      {graph.edges.map((edge) => {
        const from = nodeMap.get(edge.from);
        const to = nodeMap.get(edge.to);
        if (!from || !to) return null;
        const [x1, y1] = projectIso(from.pos);
        const [x2, y2] = projectIso(to.pos);
        const isHighlighted =
          selectedId === edge.from ||
          selectedId === edge.to ||
          (activeStep?.edgeFrom === edge.from && activeStep?.nodeId === edge.to);
        const toneClass =
          edge.tone === 'warn'
            ? 'scene-fallback__edge--warn'
            : edge.tone === 'muted'
              ? 'scene-fallback__edge--muted'
              : 'scene-fallback__edge--accent';

        return (
          <line
            key={`${edge.from}-${edge.to}`}
            x1={x1}
            y1={y1}
            x2={x2}
            y2={y2}
            className={`scene-fallback__edge ${toneClass}${isHighlighted ? ' scene-fallback__edge--active' : ''}`}
          />
        );
      })}

      {graph.nodes.map((node) => {
        const [cx, cy] = projectIso(node.pos);
        const isSelected = node.id === selectedId || activeStep?.nodeId === node.id;
        const isCore = node.kind === 'core';
        const isDiamond = node.kind === 'policy' || node.kind === 'db';
        const scale = isCore ? 1.55 : node.kind === 'db' ? 1.18 : 0.96;

        return (
          // biome-ignore lint/a11y/useSemanticElements: SVG node group needs interactive selection inside isometric vector graphic
          <g
            key={node.id}
            role="button"
            tabIndex={0}
            aria-label={`Select ${node.label}`}
            aria-pressed={isSelected}
            transform={`translate(${cx}, ${cy})`}
            className={`scene-fallback__node scene-fallback__node--${node.kind}${isSelected ? ' scene-fallback__node--active' : ''}`}
            onClick={() => onSelect(node.id)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                onSelect(node.id);
              }
            }}
          >
            {isCore ? (
              <g transform={`translate(${-16 * scale}, ${-16 * scale}) scale(${scale})`}>
                <g className="scene-fallback__brackets">
                  {GATE_BRACKET_PATHS.map((d) => (
                    <path key={d} d={d} />
                  ))}
                </g>
                <polygon points={DIAMOND_CORE_POINTS} className="scene-fallback__diamond" />
              </g>
            ) : isDiamond ? (
              <polygon
                points="0,-16 16,0 0,16 -16,0"
                transform={`scale(${scale})`}
                className="scene-fallback__hex-outer"
              />
            ) : (
              <rect
                x={-13 * scale}
                y={-13 * scale}
                width={26 * scale}
                height={26 * scale}
                className="scene-fallback__hex-outer"
              />
            )}
            <text y={isCore ? 34 : 26} textAnchor="middle" className="scene-fallback__label">
              {node.shortLabel}
            </text>
          </g>
        );
      })}
    </svg>
  );
}
