import { createContext, type ReactNode, useCallback, useContext, useEffect, useState } from 'react';

interface RouterContextValue {
  path: string;
  navigate: (to: string) => void;
}

const RouterContext = createContext<RouterContextValue>({
  path: '/',
  navigate: () => {},
});

export function normalizePath(raw: string): string {
  const withoutHash = raw.split('#')[0] ?? '/';
  const withoutQuery = withoutHash.split('?')[0] ?? '/';
  const trimmed = withoutQuery.replace(/\/+$/, '');
  return trimmed === '' ? '/' : trimmed;
}

export function RouterProvider({ initialPath, children }: { initialPath?: string; children: ReactNode }) {
  const [path, setPath] = useState<string>(() => {
    if (initialPath) return normalizePath(initialPath);
    if (typeof window !== 'undefined') return normalizePath(window.location.pathname);
    return '/';
  });

  useEffect(() => {
    const onPop = () => setPath(normalizePath(window.location.pathname));
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const navigate = useCallback((to: string) => {
    if (typeof window === 'undefined') return;
    const [rawPath = '/', hash = ''] = to.split('#');
    const next = normalizePath(rawPath);
    const current = normalizePath(window.location.pathname);
    const url = `${next === '/' ? '/' : `${next}/`}${hash ? `#${hash}` : ''}`;

    if (next !== current || hash) {
      window.history.pushState(null, '', url);
      setPath(next);
    }

    if (hash) {
      requestAnimationFrame(() => {
        const el = document.getElementById(hash);
        if (el) el.scrollIntoView({ behavior: 'smooth' });
      });
    } else {
      window.scrollTo({ top: 0, behavior: 'auto' });
    }
  }, []);

  return <RouterContext.Provider value={{ path, navigate }}>{children}</RouterContext.Provider>;
}

export function useRouter() {
  return useContext(RouterContext);
}

export function AppLink({
  href,
  className,
  children,
  'aria-current': ariaCurrent,
  onClick,
}: {
  href: string;
  className?: string;
  children: ReactNode;
  'aria-current'?: 'page' | 'true' | undefined;
  onClick?: () => void;
}) {
  const { navigate } = useRouter();
  const handleClick = (event: React.MouseEvent<HTMLAnchorElement>) => {
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return;
    }
    if (href.startsWith('/')) {
      event.preventDefault();
      navigate(href);
      onClick?.();
    }
  };

  return (
    <a href={href} className={className} aria-current={ariaCurrent} onClick={handleClick}>
      {children}
    </a>
  );
}
