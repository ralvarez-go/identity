import { SiteHeader, type SiteNavItem, type Theme } from '@ralvarez-ts/ui-landing';

import { ROUTES } from '../data/content';
import { data } from '../data/data';
import { AppLink, useRouter } from '../lib/router';
import { BrandMark } from './BrandMark';

const THEME_LABEL = {
  dark: { icon: '☀', label: 'Light' },
  light: { icon: '☾', label: 'Dark' },
} as const;

export function Header({
  theme,
  mounted,
  onToggle,
}: {
  theme: Theme;
  mounted: boolean;
  onToggle: (event: React.MouseEvent<HTMLButtonElement>) => void;
}) {
  const { path, navigate } = useRouter();
  const items: SiteNavItem[] = ROUTES.filter((r) => r.inHeader).map((r) => ({
    id: r.path.slice(1),
    label: r.label,
    href: r.path,
  }));

  const activeId = path === '/' ? null : path.slice(1);

  const actions = mounted ? (
    <button
      type="button"
      className="theme-toggle"
      onClick={onToggle}
      aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
    >
      <span aria-hidden="true">{THEME_LABEL[theme].icon}</span>
      <span>{THEME_LABEL[theme].label}</span>
    </button>
  ) : null;

  return (
    <>
      <a className="skip-link" href="#main">
        Skip to main content
      </a>
      <SiteHeader
        brand={
          <AppLink className="brand" href="/">
            <BrandMark size="md" variant="badge" />
            <span>identity</span>
            <span className="brand__ver">{data.latestTag}</span>
          </AppLink>
        }
        nav={items}
        active={activeId}
        onNavigate={(id) => navigate(`/${id}`)}
        navLabel="Primary"
        menuLabel="Menu"
        wideTools={actions}
        menuTools={actions}
        tools={
          <div className="reading-progress" aria-hidden="true">
            <i />
          </div>
        }
      />
    </>
  );
}
