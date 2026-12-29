import type { FlowSpec, SceneMode, SceneNode } from '../../data/architecture3d';
import { BrandMark } from '../BrandMark';

export function SceneInspector({
  mode,
  selectedNode,
  flowSpec,
  stepIndex,
  connections,
  onSelectNode,
  onSelectStep,
}: {
  mode: SceneMode;
  selectedNode: SceneNode;
  flowSpec: FlowSpec;
  stepIndex: number;
  connections: { inbound: string[]; outbound: string[] };
  onSelectNode: (id: string) => void;
  onSelectStep: (idx: number, nodeId: string) => void;
}) {
  return (
    <aside className="scene-inspector" aria-live="polite">
      <div className="scene-inspector__head">
        <BrandMark size="md" variant="emblem" />
        <div>
          <div className="scene-inspector__layer">{selectedNode.layer}</div>
          <h3 className="scene-inspector__title">{selectedNode.label}</h3>
        </div>
      </div>

      <p className="scene-inspector__desc">{selectedNode.summary}</p>

      {mode === 'flows' ? (
        <div className="scene-steps">
          <div className="scene-steps__caption">{flowSpec.caption}</div>
          <ol className="scene-steps__list">
            {flowSpec.steps.map((step, idx) => {
              const isCurrent = idx === stepIndex;
              return (
                <li key={step.title}>
                  <button
                    type="button"
                    aria-current={isCurrent ? 'step' : undefined}
                    className={`scene-step${isCurrent ? ' scene-step--active' : ''}${step.tone === 'warn' ? ' scene-step--warn' : ''}`}
                    onClick={() => onSelectStep(idx, step.nodeId)}
                  >
                    <span className="scene-step__title">{step.title}</span>
                    {isCurrent && <span className="scene-step__detail">{step.detail}</span>}
                  </button>
                </li>
              );
            })}
          </ol>
        </div>
      ) : (
        <div className="scene-links">
          {connections.inbound.length > 0 && (
            <div className="scene-links__group">
              <span className="scene-links__label">Inbound</span>
              <div className="scene-links__chips">
                {connections.inbound.map((id) => (
                  <button key={id} type="button" className="scene-mini-chip" onClick={() => onSelectNode(id)}>
                    {id}
                  </button>
                ))}
              </div>
            </div>
          )}
          {connections.outbound.length > 0 && (
            <div className="scene-links__group">
              <span className="scene-links__label">Targets</span>
              <div className="scene-links__chips">
                {connections.outbound.map((id) => (
                  <button key={id} type="button" className="scene-mini-chip" onClick={() => onSelectNode(id)}>
                    {id}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </aside>
  );
}
