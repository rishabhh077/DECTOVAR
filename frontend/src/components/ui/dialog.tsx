"use client";

import { AnimatePresence, motion } from "motion/react";
import { X } from "lucide-react";
import { useEffect, useRef, type ReactNode } from "react";
import { cn } from "@/lib/cn";
import { IconButton } from "./button";

/**
 * Modal built on the native <dialog>: focus trapping, Escape and the top layer come from
 * the browser. Reserved for decisions that need protected focus (approvals, deletion).
 */
export function Dialog({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  className,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  className?: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);

  return (
    <dialog
      ref={ref}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === ref.current) onClose();
      }}
      aria-labelledby="dv-dialog-title"
      className="m-auto max-h-[calc(100dvh-2rem)] w-[min(560px,calc(100vw-2rem))] overflow-visible bg-transparent p-0 text-ink backdrop:bg-[oklch(0.1_0.005_170/0.7)] backdrop:backdrop-blur-[3px]"
    >
      <AnimatePresence>
        {open ? (
          <motion.div
            initial={{ opacity: 0, y: 12, scale: 0.985 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 8 }}
            transition={{ duration: 0.22, ease: [0.16, 1, 0.3, 1] }}
            className={cn("rounded-lg border border-line-strong bg-overlay shadow-float", className)}
          >
            <div className="flex items-start justify-between gap-4 px-5 pt-5">
              <div>
                <h2 id="dv-dialog-title" className="font-display text-lg font-semibold tracking-[-0.01em]">
                  {title}
                </h2>
                {description ? <div className="mt-1 text-[13.5px] leading-5 text-ink-2">{description}</div> : null}
              </div>
              <IconButton label="Close" onClick={onClose} className="-mt-1 -mr-1">
                <X className="size-4" aria-hidden />
              </IconButton>
            </div>
            {children ? <div className="px-5 pt-4">{children}</div> : null}
            {footer ? <div className="mt-5 flex flex-wrap justify-end gap-2 border-t border-line px-5 py-4">{footer}</div> : null}
          </motion.div>
        ) : null}
      </AnimatePresence>
    </dialog>
  );
}
