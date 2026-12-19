import { useState } from 'react';
import { XIcon } from 'lucide-react';
import { Dialog as DialogPrimitive } from 'radix-ui';
import {
  Dialog,
  DialogClose,
  DialogDescription,
  DialogOverlay,
  DialogPortal,
  DialogTitle
} from './ui/dialog.jsx';
import { Button } from './ui/button.jsx';
import { DISAPPEARING_OPTIONS } from '../lib/disappearing.js';

export default function DisappearingDialog({ value, onSave, onClose }) {
  const [selected, setSelected] = useState(value || 0);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);

  async function handleSave() {
    setSaving(true);
    setError(null);
    const ok = await onSave(selected);
    setSaving(false);
    if (ok) onClose();
    else setError('Could not update disappearing messages');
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
          role="dialog"
          aria-labelledby="disappearing-title"
          aria-describedby="disappearing-desc"
          className="fixed top-1/2 left-1/2 z-50 flex w-[440px] max-w-[calc(100vw-32px)] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-[10px] border border-line bg-surface-raised p-0 shadow-modal outline-none duration-100 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95"
        >
          <header className="flex shrink-0 items-center justify-between border-b border-line-soft px-6 py-4">
            <DialogTitle
              id="disappearing-title"
              className="font-serif text-[20px] font-semibold leading-[1.25] tracking-[-0.01em] text-ink"
            >
              Disappearing messages
            </DialogTitle>
            <DialogClose asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label="Close"
                className="size-8 shrink-0 text-ink-muted hover:text-ink"
              >
                <XIcon className="size-[18px]" />
              </Button>
            </DialogClose>
          </header>

          <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-6 py-5">
            <DialogDescription
              id="disappearing-desc"
              className="text-[12.5px] leading-relaxed text-ink-faint"
            >
              New messages in this conversation disappear for both of you after the selected
              time. Messages already sent keep their timer.
            </DialogDescription>
            <fieldset className="space-y-1.5">
              <legend className="sr-only">Disappearing message timer</legend>
              {DISAPPEARING_OPTIONS.map((option) => (
                <label
                  key={option.seconds}
                  className={`flex cursor-pointer items-center gap-3 rounded-[9px] border px-3 py-2.5 text-[13.5px] ${
                    selected === option.seconds
                      ? 'border-accent-line bg-accent-soft text-ink'
                      : 'border-line bg-bg text-ink-muted hover:bg-surface-2'
                  }`}
                >
                  <input
                    type="radio"
                    name="disappearing"
                    value={option.seconds}
                    checked={selected === option.seconds}
                    onChange={() => setSelected(option.seconds)}
                    style={{
                      width: 16,
                      height: 16,
                      flex: '0 0 16px',
                      padding: 0,
                      accentColor: 'var(--brand)'
                    }}
                  />
                  {option.label}
                </label>
              ))}
            </fieldset>
            {error ? (
              <p role="alert" className="text-[12.5px] text-danger">
                {error}
              </p>
            ) : null}
          </div>

          <footer className="flex shrink-0 justify-end gap-2 border-t border-line-soft px-6 py-3.5">
            <Button
              type="button"
              variant="ghost"
              onClick={onClose}
              className="h-9 rounded-[9px] px-3 text-ink-muted hover:text-ink"
            >
              Cancel
            </Button>
            <Button
              type="button"
              onClick={handleSave}
              disabled={saving}
              className="h-9 rounded-[9px] bg-brand px-4 text-primary-foreground hover:bg-brand/90"
            >
              {saving ? 'Saving…' : 'Save'}
            </Button>
          </footer>
        </DialogPrimitive.Content>
      </DialogPortal>
    </Dialog>
  );
}
