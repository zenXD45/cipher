import { useState } from 'react';
import { AliasProvider } from './context/AliasContext.jsx';
import { AuthProvider, useAuth } from './context/AuthContext.jsx';
import { ChatProvider } from './context/ChatContext.jsx';
import DeviceGate from './components/DeviceGate.jsx';
import PairingDialog from './components/PairingDialog.jsx';
import ChatLayout from './pages/ChatLayout.jsx';
import InviteScreen from './pages/InviteScreen.jsx';
import Login from './pages/Login.jsx';
import Signup from './pages/Signup.jsx';
import { forgetInvite } from './lib/invite.js';

function Gate({ initialInvite }) {
  const { user, ready, deviceStatus } = useAuth();
  const [mode, setMode] = useState('login');
  const [inviteToken, setInviteToken] = useState(initialInvite ?? null);
  const [pairingOpen, setPairingOpen] = useState(false);

  if (!ready) {
    return (
      <div className="boot" role="status">
        <span className="boot-ring" aria-hidden="true" />
        <p>Opening the vault…</p>
      </div>
    );
  }

  if (user) {
    if (deviceStatus === 'pending') return <DeviceGate />;

    return (
      <>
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
        {deviceStatus === 'certified' ? (
          <button
            type="button"
            data-testid="add-device-button"
            className="fixed bottom-4 right-4 z-40 rounded-full border border-line bg-surface px-3.5 py-2 text-[12px] font-semibold text-ink shadow-card"
            onClick={() => setPairingOpen(true)}
          >
            Add a device
          </button>
        ) : null}
        {pairingOpen ? <PairingDialog onClose={() => setPairingOpen(false)} /> : null}
      </>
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
