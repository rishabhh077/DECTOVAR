"use client";

import { useState } from "react";
import { AuditPanel, SensorsPanel, UsersPanel } from "@/components/settings/admin";
import { RuleRow } from "@/components/settings/rules";
import { Page, PageHeader } from "@/components/shell/page";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { Segmented } from "@/components/ui/segmented";
import { SkeletonRows } from "@/components/ui/skeleton";
import { ErrorState } from "@/components/ui/states";
import { endpoints } from "@/lib/api/endpoints";
import type { Rule } from "@/lib/api/types";
import { useResource } from "@/lib/api/use-resource";
import { MODULE_INFO } from "@/lib/domain";
import { can } from "@/lib/roles";
import { useSession } from "@/lib/session";
import { useQueryState } from "@/lib/use-query-state";

const TABS = ["rules", "sensors", "users", "audit"] as const;
type Tab = (typeof TABS)[number];
const TAB_LABEL: Record<Tab, string> = { rules: "Detection rules", sensors: "Sensors", users: "Users", audit: "Audit log" };

export function SettingsScreen() {
  const { user } = useSession();
  const admin = can(user?.role, "manage_users");
  // What a role can't use is not offered; the API refuses it as well (403).
  const visible: readonly Tab[] = admin ? TABS : ["rules"];
  const [tabRaw, setTab] = useQueryState<Tab>("tab", "rules", TABS);
  const tab: Tab = visible.includes(tabRaw) ? tabRaw : "rules";

  return (
    <Page className="max-w-[1180px]">
      <PageHeader
        title="System Settings"
        description={admin ? "Detection rules, the sensors that send events, who can sign in, and what everyone has changed." : "The detection rules in use. Changing them, and managing sensors, users and the audit log, is for admins."}
      >
        {visible.length > 1 ? (
          <Segmented label="Settings section" size="md" value={tab} onChange={setTab} options={visible.map((t) => ({ value: t, label: TAB_LABEL[t] }))} className="max-w-full flex-wrap" />
        ) : null}
      </PageHeader>
      {tab === "rules" ? <RulesSection canEdit={can(user?.role, "edit_rules")} /> : null}
      {tab === "sensors" ? (
        <Panel aria-labelledby="sensors-title">
          <PanelHeader id="sensors-title" title="Sensors" description="Each sensor posts events to /ingest with its own key. Deleting a sensor revokes its key." />
          <PanelBody>
            <SensorsPanel />
          </PanelBody>
        </Panel>
      ) : null}
      {tab === "users" ? (
        <Panel aria-labelledby="users-title">
          <PanelHeader id="users-title" title="Users" />
          <PanelBody>
            <UsersPanel meId={user?.id ?? null} />
          </PanelBody>
        </Panel>
      ) : null}
      {tab === "audit" ? (
        <Panel aria-labelledby="audit-title">
          <PanelHeader id="audit-title" title="Audit log" description="Every sign-in, change and decision, with who made it and from where." />
          <PanelBody>
            <AuditPanel />
          </PanelBody>
        </Panel>
      ) : null}
    </Page>
  );
}

function RulesSection({ canEdit }: { canEdit: boolean }) {
  const rules = useResource("rules", (s) => endpoints.rules(s));
  const model = useResource("model", (s) => endpoints.model(s));
  const modelReady = model.data ? model.data.status === "ready" : null;
  const [saved, setSaved] = useState<Record<string, Rule>>({});
  if (rules.status === "loading") return <Panel className="p-5"><SkeletonRows rows={6} /></Panel>;
  if (rules.status === "error" && !rules.data) return <ErrorState error={rules.error} onRetry={rules.reload} />;
  const items = (rules.data?.items ?? []).map((r) => saved[r.id] ?? r);
  const groups = MODULE_INFO.map((m) => ({ m, rules: items.filter((r) => r.module === m.id) })).filter((g) => g.rules.length);
  return (
    <div className="space-y-5">
      {groups.map(({ m, rules: rs }) => (
        <Panel key={m.id} aria-labelledby={`rules-${m.id}`}>
          <PanelHeader id={`rules-${m.id}`} title={`${m.name} · ${m.role}`} description={m.summary} />
          <PanelBody>
            <ul className="space-y-2.5">
              {rs.map((r) => (
                <RuleRow key={r.id} rule={r} canEdit={canEdit} modelReady={modelReady} onSaved={(n) => setSaved((s) => ({ ...s, [n.id]: n }))} />
              ))}
            </ul>
          </PanelBody>
        </Panel>
      ))}
    </div>
  );
}
