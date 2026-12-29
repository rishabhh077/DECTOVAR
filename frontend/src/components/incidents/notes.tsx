"use client";

import { MessageSquarePlus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Field, Textarea, useFieldId } from "@/components/ui/field";
import { toProblem } from "@/lib/api/client";
import { formatDateTime, formatRelative } from "@/lib/format";

const MAX = 10_000;

export interface NoteLike {
  id: string;
  author: { name: string } | null;
  body: string;
  created_at: string;
}

/** Analyst notes, oldest first. Bodies are plain text, never HTML. */
export function NoteList({ notes }: { notes: NoteLike[] }) {
  if (notes.length === 0) return <p className="text-[13px] text-ink-3">No notes yet.</p>;
  return (
    <ol className="space-y-3" aria-label="Notes">
      {notes.map((n) => (
        <li key={n.id} className="rounded-md border border-line bg-sunken px-3.5 py-3">
          <p className="flex flex-wrap items-baseline gap-x-2 text-[12px] text-ink-3">
            <span className="font-medium text-ink-2">{n.author?.name ?? "Unknown"}</span>
            <time dateTime={n.created_at} title={formatDateTime(n.created_at)}>
              {formatRelative(n.created_at)}
            </time>
          </p>
          <p className="mt-1 text-[13.5px] leading-6 break-words whitespace-pre-wrap text-ink">{n.body}</p>
        </li>
      ))}
    </ol>
  );
}

/** "Add note". Keeps the draft when the API refuses, and says why. */
export function NoteForm({
  onSubmit,
  disabledReason,
  placeholder = "What you checked, what you found, what happens next.",
}: {
  onSubmit: (body: string) => Promise<void>;
  disabledReason?: string | null;
  placeholder?: string;
}) {
  const id = useFieldId("note");
  const [body, setBody] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const trimmed = body.trim();

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!trimmed || busy) return;
    setBusy(true);
    setError(null);
    try {
      await onSubmit(trimmed);
      setBody("");
    } catch (err) {
      const p = toProblem(err);
      setError(p.status === 403 ? "Your role can't add notes." : `The note wasn't saved: ${p.message}`);
    } finally {
      setBusy(false);
    }
  }

  if (disabledReason) return <p className="text-[12.5px] text-ink-3">{disabledReason}</p>;
  return (
    <form onSubmit={submit} className="space-y-2.5">
      <Field label="Note" htmlFor={id} error={error} hint={body.length > MAX * 0.9 ? `${body.length} of ${MAX} characters` : undefined}>
        <Textarea
          id={id}
          value={body}
          maxLength={MAX}
          rows={3}
          placeholder={placeholder}
          onChange={(e) => setBody(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) void submit(e);
          }}
          aria-invalid={error ? true : undefined}
        />
      </Field>
      <div className="flex items-center gap-3">
        <Button type="submit" size="sm" variant="secondary" loading={busy} disabled={!trimmed} icon={<MessageSquarePlus className="size-4" aria-hidden />}>
          Add note
        </Button>
        <span className="hidden text-[12px] text-ink-3 sm:inline">⌘ Enter adds it</span>
      </div>
    </form>
  );
}
