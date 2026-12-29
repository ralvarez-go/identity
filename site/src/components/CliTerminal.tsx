import { useState } from 'react';

import { CLI_ITEMS, type CliItem } from '../data/content';
import { HighlightedCode } from './CodeBlock';
import { TabBar } from './TabBar';

export function CliTerminal() {
  const [active, setActive] = useState<CliItem>(CLI_ITEMS[0] as CliItem);

  return (
    <div className="cli">
      <TabBar
        items={CLI_ITEMS}
        activeId={active.id}
        onSelect={(id) => {
          const next = CLI_ITEMS.find((item) => item.id === id);
          if (next) setActive(next);
        }}
        ariaLabel="CLI commands"
        idPrefix="cli"
        panelId={() => 'cli-panel'}
        listClassName="cli__tabs"
        tabClassName="cli__tab"
        activeTabClassName="cli__tab--active"
      />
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
          <HighlightedCode code={active.cmd} lang="shell" />
        </div>
        <div className="cli__out">{active.output}</div>
        <div className="cli__note">{active.note}</div>
      </div>
    </div>
  );
}
