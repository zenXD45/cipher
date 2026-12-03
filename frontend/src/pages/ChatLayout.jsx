import { useState } from 'react';
import Sidebar from '../components/Sidebar.jsx';
import ChatWindow from '../components/ChatWindow.jsx';
import ProfileModal from '../components/ProfileModal.jsx';
import { useChat } from '../context/ChatContext.jsx';
import { useTheme } from '../lib/theme.js';

export default function ChatLayout() {
  const { selectedPeerId } = useChat();
  const { isDark, toggle } = useTheme();
  const [profileOpen, setProfileOpen] = useState(false);

  return (
    <main
      className={`shell flex h-[100dvh] w-full min-w-0 flex-row overflow-hidden bg-bg p-0 min-[861px]:gap-[10px] min-[861px]:p-[10px] ${
        selectedPeerId ? 'has-thread' : ''
      }`}
    >
      <Sidebar
        onOpenSettings={() => setProfileOpen(true)}
        isDark={isDark}
        onToggleTheme={toggle}
      />
      <div
        className={`thread-panel min-h-0 min-w-0 flex-1 border-line bg-surface shadow-card min-[861px]:rounded-[14px] min-[861px]:border ${
          selectedPeerId ? '' : 'max-[861px]:hidden'
        }`}
      >
        <ChatWindow />
      </div>
      {profileOpen ? <ProfileModal onClose={() => setProfileOpen(false)} /> : null}
    </main>
  );
}
