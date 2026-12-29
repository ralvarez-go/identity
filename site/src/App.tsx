import { SiteFooter, useScrollChrome, useTheme } from '@ralvarez-ts/ui-landing';
import { MotionConfig } from 'motion/react';
import { useEffect } from 'react';

import { BrandMark } from './components/BrandMark';
import { Header } from './components/Header';
import { ROUTES } from './data/content';
import { data } from './data/data';
import { RouterProvider, useRouter } from './lib/router';
import { AdaptersPage } from './pages/AdaptersPage';
import { ApiPage } from './pages/ApiPage';
import { ChangelogPage } from './pages/ChangelogPage';
import { CliPage } from './pages/CliPage';
import { ConceptsPage } from './pages/ConceptsPage';
import { GuidesPage } from './pages/GuidesPage';
import { HomePage } from './pages/HomePage';
import { QuickstartPage } from './pages/QuickstartPage';
import { SecurityPage } from './pages/SecurityPage';

const FOOTER_LINKS = ROUTES.filter((r) => r.path !== '/').map((r) => ({
  label: r.label,
  href: r.path,
}));

function PageView() {
  const { path } = useRouter();
  const routeMeta = ROUTES.find((r) => r.path === path) ?? ROUTES[0];

  useEffect(() => {
    if (routeMeta) document.title = routeMeta.title;
  }, [routeMeta]);

  switch (path) {
    case '/concepts':
      return <ConceptsPage />;
    case '/quickstart':
      return <QuickstartPage />;
    case '/guides':
      return <GuidesPage />;
    case '/adapters':
      return <AdaptersPage />;
    case '/cli':
      return <CliPage />;
    case '/security':
      return <SecurityPage />;
    case '/api':
      return <ApiPage />;
    case '/changelog':
      return <ChangelogPage />;
    default:
      return <HomePage />;
  }
}

export default function App({ initialPath }: { initialPath?: string }) {
  const { theme, toggle, mounted } = useTheme({ storageKey: 'identity-theme' });
  useScrollChrome({ header: '.ui-site-header' });

  return (
    <MotionConfig reducedMotion="user">
      <RouterProvider initialPath={initialPath}>
        <Header theme={theme} mounted={mounted} onToggle={toggle} />
        <main id="main">
          <PageView />
        </main>
        <SiteFooter
          credit="A ralvarez-go library"
          links={FOOTER_LINKS}
          navLabel="Footer"
          note={
            <span className="footer-brand">
              <BrandMark size="sm" variant="badge" />
              <span>{`${data.modulePath} · ${data.latestTag} · Go ${data.goVersion} · MIT license. Counts generated from source.`}</span>
            </span>
          }
        />
      </RouterProvider>
    </MotionConfig>
  );
}
