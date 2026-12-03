import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.jsx';
import { initTheme } from './lib/theme.js';
import { captureInvite, getStoredInvite } from './lib/invite.js';
import { registerPushWorker } from './lib/push.js';
import './index.css';

initTheme();
registerPushWorker();

const initialInvite = captureInvite() ?? getStoredInvite();

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App initialInvite={initialInvite} />
  </StrictMode>
);
