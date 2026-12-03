import { useRef, useState } from 'react';
import { Dialog as DialogPrimitive } from 'radix-ui';
import {
  Dialog,
  DialogDescription,
  DialogOverlay,
  DialogPortal,
  DialogTitle
} from './ui/dialog.jsx';
import { Button } from './ui/button.jsx';
import { Input } from './ui/input.jsx';
import { MAX_ALIAS_CHARS } from '../lib/aliases.js';

const inputClass = 'h-11 rounded-[9px] border-line-control bg-bg text-ink dark:bg-bg';

export default function NicknameDialog({ peer, alias, onSet, onClear, onClose }) {
  const [draft, setDraft] = useState(alias || '');
  const inputRef = useRef(null);

  function handleSubmit(event) {
    event.preventDefault();
    onSet(draft);
    onClose();
  }

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogPortal>
        <DialogOverlay className="bg-[rgb(48_40_22_/_0.32)]" />
        <DialogPrimitive.Content
          aria-labelledby="nickname-title"
          aria-describedby="nickname-desc"
          onOpenAutoFocus={(event) => {
            event.preventDefault();
            inputRef.current?.focus();
            inputRef.current?.select();
          }}
          className="fixed top-1/2 left-1/2 z-50 flex w-[440px] max-w-[calc(100vw-32px)] flex-col overflow-hidden rounded-[10px] border border-line bg-surface-raised p-0 shadow-modal outline-none duration-100 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95"
        >
          <header className="shrink-0 border-b border-line-soft px-6 py-4">
            <DialogTitle
              id="nickname-title"
              className="font-serif text-[20px] font-semibold leading-[1.25] tracking-[-0.01em] text-ink"
            >
              Set nickname
            </DialogTitle>
          </header>

          <form
            id="nickname-form"
            onSubmit={handleSubmit}
            className="min-h-0 flex-1 space-y-3 overflow-y-auto px-6 py-5"
          >
            <DialogDescription
              id="nickname-desc"
              className="text-[12.5px] leading-relaxed text-ink-faint"
            >
              Only you see this nickname. It stays in this browser and is never sent to the
              server.
            </DialogDescription>
            <p className="text-[12.5px] leading-relaxed text-ink-muted">
              Their username is <strong className="font-semibold text-ink">{peer.username}</strong>{' '}
              and always stays visible.
            </p>
            <label className="field grid gap-1.5">
              <span className="text-[12px] font-semibold text-ink-muted">Nickname</span>
              <Input
                ref={inputRef}
                name="nickname"
                aria-label="Nickname"
                autoComplete="off"
                spellCheck="false"
                maxLength={MAX_ALIAS_CHARS}
                placeholder={peer.username}
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                className={inputClass}
              />
            </label>
            <p className="text-[11.5px] text-ink-faint">
              Up to {MAX_ALIAS_CHARS} characters. Leave it empty to use the username.
            </p>
          </form>

          <footer className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-line-soft bg-surface-raised px-6 py-3.5">
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                onClear();
                onClose();
              }}
              disabled={!alias}
              className="h-9 rounded-[9px] px-2 text-danger hover:bg-transparent hover:text-danger"
            >
              Clear nickname
            </Button>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="ghost"
                onClick={onClose}
                className="h-9 rounded-[9px] px-3 text-ink-muted hover:text-ink"
              >
                Cancel
              </Button>
              <Button
                type="submit"
                form="nickname-form"
                className="h-9 rounded-[9px] bg-brand px-4 text-primary-foreground hover:bg-brand/90"
              >
                Set nickname
              </Button>
            </div>
          </footer>
        </DialogPrimitive.Content>
      </DialogPortal>
    </Dialog>
  );
}
