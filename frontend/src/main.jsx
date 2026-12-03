import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.jsx';
import { initTheme } from './lib/theme.js';
import { captureInvite, getStoredInvite } from './lib/invite.js';
import './index.css';

initTheme();

const initialInvite = captureInvite() ?? getStoredInvite();

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App initialInvite={initialInvite} />
  </StrictMode>
);
