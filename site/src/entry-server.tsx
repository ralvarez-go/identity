import { renderToString } from 'react-dom/server';

import App from './App';
import { ROUTES } from './data/content';

export { ROUTES };

export function render(path: string): string {
  return renderToString(<App initialPath={path} />);
}
