import { createRoot, hydrateRoot } from 'react-dom/client';

import '@ralvarez-ts/ui-landing/site-header.css';
import '@ralvarez-ts/ui-landing/site-footer.css';
import App from './App';
import './styles/index.css';

const root = document.getElementById('root');
if (!root) throw new Error('#root is missing from index.html');

if (root.hasChildNodes()) hydrateRoot(root, <App />);
else createRoot(root).render(<App />);
