import { useState } from 'react';

import { ARCH_ADAPTERS, ARCH_CORE, ARCH_LEAVES, type ArchNode } from '../data/content';
import { CodeBlock } from './CodeBlock';
import { MlDsaRuler } from './MlDsaRuler';
import { TabBar } from './TabBar';

type TabId = 'gate' | 'pqc' | 'wire';

const WIRE_SNIPPET = `// Apply core schema before serving traffic
if err := migrate.Up(ctx, db); err != nil {
    return err
}

svc, err := identity.New(identity.Deps{
    Users:     user.NewService(userpg.NewStore(pool)),
    Store:     authpg.NewStore(pool), // all 8 auth store ports
    PermCache: authvalkey.NewPermCache(vk),
    PreAuth:   authvalkey.NewPreAuth(vk),
    Issuer:    issuer,
    Hasher:    argon2id.New(argon2id.Config{}),
    Limiter:   authvalkey.NewThrottle(vk, 10, 15*time.Minute),
    TOTP:      authtotp.New(),
    WebAuthn:  webAuthn,
    Mailer:    mailer,
}, identity.WithPasswordPolicy(hibp.New(hibp.Config{})))`;

const TABS: { id: TabId; label: string }[] = [
  { id: 'gate', label: 'Import gate' },
  { id: 'pqc', label: 'ML-DSA cookie split' },
  { id: 'wire', label: 'Wire once' },
];

export function BoundaryConsole() {
  const [tab, setTab] = useState<TabId>('gate');
  const [selected, setSelected] = useState<ArchNode>(ARCH_CORE[0] as ArchNode);

  return (
    <div className="console">
      <TabBar
        items={TABS}
        activeId={tab}
        onSelect={setTab}
        ariaLabel="Architecture views"
        idPrefix="console"
        layoutId="console-tab-indicator"
        listClassName="console__tabs"
        tabClassName="console__tab"
        activeTabClassName="console__tab--active"
      />

      <div
        key={tab}
        className="console__panel motion-panel"
        role="tabpanel"
        id={`console-panel-${tab}`}
        aria-labelledby={`console-tab-${tab}`}
      >
        {tab === 'gate' && (
          <div className="arch-stage">
            <div className="arch-ring">
              <div className="arch-ring__head">
                <span>Adapters (rank 3)</span>
                <span className="arch-ring__meta">drivers, crypto, HTTP</span>
              </div>
              <div className="arch-chips">
                {ARCH_ADAPTERS.map((node) => (
                  <button
                    key={node.id}
                    type="button"
                    aria-pressed={selected.id === node.id}
                    className={`arch-chip${selected.id === node.id ? ' arch-chip--active' : ''}`}
                    onClick={() => setSelected(node)}
                  >
                    {node.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="arch-arrow" aria-hidden="true">
              dependencies point strictly inward ↓
            </div>

            <div className="arch-ring arch-ring--core">
              <div className="arch-ring__head">
                <span>Module root &amp; slices (ranks 1–2)</span>
                <span className="arch-ring__meta">zero drivers, zero crypto</span>
              </div>
              <div className="arch-chips">
                {ARCH_CORE.map((node) => (
                  <button
                    key={node.id}
                    type="button"
                    aria-pressed={selected.id === node.id}
                    className={`arch-chip${selected.id === node.id ? ' arch-chip--active' : ''}`}
                    onClick={() => setSelected(node)}
                  >
                    {node.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="arch-arrow" aria-hidden="true">
              leaf packages (rank 0) ↓
            </div>

            <div className="arch-ring">
              <div className="arch-ring__head">
                <span>Leaves</span>
                <span className="arch-ring__meta">no slice imports</span>
              </div>
              <div className="arch-chips">
                {ARCH_LEAVES.map((node) => (
                  <button
                    key={node.id}
                    type="button"
                    aria-pressed={selected.id === node.id}
                    className={`arch-chip${selected.id === node.id ? ' arch-chip--active' : ''}`}
                    onClick={() => setSelected(node)}
                  >
                    {node.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="note-box" aria-live="polite">
              <strong>{selected.id}</strong> — {selected.summary}
            </div>
          </div>
        )}

        {tab === 'pqc' && (
          <div className="arch-stage">
            <MlDsaRuler />
            <div className="note-box">
              <strong>ADR 0013</strong> — Sign with ML-DSA-65 without adding a server-side session store. Writing a
              one-part token or signing out clears <code>.1</code> automatically.
            </div>
          </div>
        )}

        {tab === 'wire' && <CodeBlock title="bootstrap.go" code={WIRE_SNIPPET} />}
      </div>
    </div>
  );
}
