import { useState } from 'react';

import { CLI_ITEMS, type CliItem } from '../data/content';

export function CliTerminal() {
  const [active, setActive] = useState<CliItem>(CLI_ITEMS[0] as CliItem);

  return (
    <div className="cli">
      <div className="cli__tabs" role="tablist" aria-label="CLI commands">
        {CLI_ITEMS.map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            id={`cli-tab-${item.id}`}
            aria-controls="cli-panel"
            aria-selected={active.id === item.id}
            tabIndex={active.id === item.id ? 0 : -1}
            className={`cli__tab${active.id === item.id ? ' cli__tab--active' : ''}`}
            onClick={() => setActive(item)}
          >
            {item.label}
          </button>
        ))}
      </div>
      <div
        key={active.id}
        className="cli__body motion-panel"
        id="cli-panel"
        role="tabpanel"
        aria-labelledby={`cli-tab-${active.id}`}
      >
        <div className="cli__cmd">
          <span className="cli__prompt" aria-hidden="true">
            $
          </span>
          {active.cmd}
        </div>
        <div className="cli__out">{active.output}</div>
        <div className="cli__note">{active.note}</div>
      </div>
    </div>
  );
}
