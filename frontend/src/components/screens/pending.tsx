import { Construction } from "lucide-react";
import { Page, PageHeader } from "@/components/shell/page";
import { EmptyState } from "@/components/ui/states";

/** Temporary frame for a screen whose API is not wired yet. Shows no data, invented or otherwise. */
export function PendingScreen({ title, description, task }: { title: string; description: string; task: string }) {
  return (
    <Page>
      <PageHeader title={title} description={description} />
      <EmptyState icon={Construction} title="This screen is being connected to the API">
        It will show real data from the DECTOVAR backend ({task}). Until then nothing is displayed here, so nothing on
        this page can be mistaken for real activity.
      </EmptyState>
    </Page>
  );
}
