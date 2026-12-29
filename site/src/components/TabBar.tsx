import { motion } from 'motion/react';

export interface TabItem<T extends string = string> {
  id: T;
  label: string;
}

export function TabBar<T extends string>({
  items,
  activeId,
  onSelect,
  ariaLabel,
  idPrefix,
  panelId,
  layoutId,
  listClassName,
  tabClassName,
  activeTabClassName,
}: {
  items: readonly TabItem<T>[];
  activeId: T;
  onSelect: (id: T) => void;
  ariaLabel: string;
  idPrefix: string;
  panelId?: (id: T) => string;
  layoutId?: string;
  listClassName: string;
  tabClassName: string;
  activeTabClassName: string;
}) {
  const onKeyDown = (event: React.KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIdx: number | null = null;
    if (event.key === 'ArrowRight') nextIdx = (index + 1) % items.length;
    else if (event.key === 'ArrowLeft') nextIdx = (index - 1 + items.length) % items.length;
    else if (event.key === 'Home') nextIdx = 0;
    else if (event.key === 'End') nextIdx = items.length - 1;
    if (nextIdx !== null) {
      event.preventDefault();
      const target = items[nextIdx];
      if (target) onSelect(target.id);
    }
  };

  return (
    <div className={listClassName} role="tablist" aria-label={ariaLabel}>
      {items.map((item, idx) => {
        const active = item.id === activeId;
        const controls = panelId ? panelId(item.id) : `${idPrefix}-panel-${item.id}`;
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            id={`${idPrefix}-tab-${item.id}`}
            aria-controls={controls}
            aria-selected={active}
            tabIndex={active ? 0 : -1}
            className={`${tabClassName}${active ? ` ${activeTabClassName}` : ''}`}
            onClick={() => onSelect(item.id)}
            onKeyDown={(e) => onKeyDown(e, idx)}
          >
            <span>{item.label}</span>
            {active && layoutId && (
              <motion.span
                className="tab-indicator"
                layoutId={layoutId}
                transition={{ type: 'spring', stiffness: 460, damping: 36 }}
                aria-hidden="true"
              />
            )}
          </button>
        );
      })}
    </div>
  );
}
