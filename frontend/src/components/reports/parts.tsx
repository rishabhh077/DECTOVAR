"use client";

import { FileJson, FileSpreadsheet, FileText } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { OriginStamp } from "@/components/ui/origin";
import { useToast } from "@/components/ui/toast";
import { downloadReport, type ReportFormat } from "@/lib/api/endpoints";
import { toProblem } from "@/lib/api/client";
import type { Origin } from "@/lib/domain";

/** Every origin a report contains, live included, so a listed report is never mistaken for live data. */
export function ReportOrigins({ origins }: { origins: Origin[] }) {
  if (origins.length === 0)
    return <span className="text-[12px] text-ink-3">No data</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {origins.map((o) => (
        <OriginStamp key={o} origin={o} showLive size="xs" />
      ))}
    </span>
  );
}

const FORMATS: { f: ReportFormat; label: string; Icon: typeof FileText }[] = [
  { f: "pdf", label: "PDF", Icon: FileText },
  { f: "csv", label: "CSV", Icon: FileSpreadsheet },
  { f: "json", label: "JSON", Icon: FileJson },
];

export function DownloadButtons({
  reportId,
  size = "sm",
  compact = false,
}: {
  reportId: string;
  size?: "sm" | "md";
  /** Short visible labels ("PDF") for list rows; the accessible name stays "Download PDF". */
  compact?: boolean;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState<ReportFormat | null>(null);
  return (
    <span className={compact ? "inline-flex shrink-0 items-center gap-1.5" : "inline-flex flex-wrap items-center gap-1.5"}>
      {FORMATS.map(({ f, label, Icon }) => (
        <Button
          key={f}
          size={size}
          variant="quiet"
          loading={busy === f}
          icon={
            busy === f ? undefined : <Icon className="size-3.5" aria-hidden />
          }
          onClick={async () => {
            setBusy(f);
            try {
              const name = await downloadReport(reportId, f);
              toast.push({
                tone: "success",
                title: `Downloaded ${label}`,
                body: name,
              });
            } catch (e) {
              toast.push({
                tone: "error",
                title: `The ${label} didn't download`,
                body: toProblem(e).message,
              });
            } finally {
              setBusy(null);
            }
          }}
        >
          {compact ? <span className="sr-only">Download </span> : "Download "}
          {label}
        </Button>
      ))}
    </span>
  );
}
