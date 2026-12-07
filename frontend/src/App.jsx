import { useState } from 'react';
import { AliasProvider } from './context/AliasContext.jsx';
import { AuthProvider, useAuth } from './context/AuthContext.jsx';
import { ChatProvider } from './context/ChatContext.jsx';
import DeviceBlocked from './components/DeviceBlocked.jsx';
import DeviceGate from './components/DeviceGate.jsx';
import ResetIdentityDialog from './components/ResetIdentityDialog.jsx';
import ChatLayout from './pages/ChatLayout.jsx';
import InviteScreen from './pages/InviteScreen.jsx';
import Login from './pages/Login.jsx';
import Signup from './pages/Signup.jsx';
import { forgetInvite } from './lib/invite.js';

function Gate({ initialInvite }) {
  const { user, ready, deviceStatus, bootstrapError } = useAuth();
  const [mode, setMode] = useState('login');
  const [inviteToken, setInviteToken] = useState(initialInvite ?? null);
  const [resetOpen, setResetOpen] = useState(false);

  if (!ready) {
    return (
      <div className="boot" role="status">
        <span className="boot-ring" aria-hidden="true" />
        <p>Opening the vault…</p>
      </div>
    );
  }

  if (user) {
    if (bootstrapError === 'lost-key') return <DeviceBlocked reason="lost-key" />;
    if (deviceStatus === 'revoked') return <DeviceBlocked reason="revoked" />;
    if (deviceStatus !== 'certified') {
      return (
        <>
          <DeviceGate onRequestReset={() => setResetOpen(true)} />
          {resetOpen ? <ResetIdentityDialog onClose={() => setResetOpen(false)} /> : null}
        </>
      );
    }

    return (
      <AliasProvider>
        <ChatProvider>
          {inviteToken ? (
            <InviteScreen
              token={inviteToken}
              onDone={() => {
                forgetInvite();
                setInviteToken(null);
              }}
            />
          ) : (
            <ChatLayout />
          )}
        </ChatProvider>
      </AliasProvider>
    );
  }

  return mode === 'login' ? (
    <Login invite={Boolean(inviteToken)} onSwitch={() => setMode('signup')} />
  ) : (
    <Signup invite={Boolean(inviteToken)} onSwitch={() => setMode('login')} />
  );
}

export default function App({ initialInvite }) {
  return (
    <AuthProvider>
      <Gate initialInvite={initialInvite} />
    </AuthProvider>
  );
}
