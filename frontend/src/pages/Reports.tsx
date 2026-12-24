import { useState } from "react";
import { url } from "../api";
import { useApi, useTitle } from "../hooks";
import type { CampaignListItem, Page, RunRow } from "../types";
import { Empty, Load, PageHead, Panel, Select } from "../ui";

const short = (value: string | null) => (value ?? "").slice(0, 16).replace("T", " ");

function Links({ path, params, ready }: { path: string; params?: Record<string, string>; ready: boolean }) {
  if (!ready) return <p className="muted">Choose first.</p>;
  return (
    <div className="actions">
      <a className="btn primary" href={url(path, params)} target="_blank" rel="noreferrer">Open report</a>
      {(["html", "json", "csv"] as const).map((f) => <a key={f} className="btn plain" href={url(path, { ...params, format: f, download: true })}>{f.toUpperCase()}</a>)}
    </div>
  );
}

export function Reports() {
  useTitle("Reports");
  const campaigns = useApi<Page<CampaignListItem>>("/campaigns", { limit: 200 });
  const runs = useApi<Page<RunRow>>("/runs", { limit: 200 });
  const [campaign, setCampaign] = useState("");
  const [run, setRun] = useState("");
  const [before, setBefore] = useState("");
  const [after, setAfter] = useState("");
  return (
    <>
      <PageHead title="Reports" lead="Made from the stored evidence when you open them. Synthetic data is labelled in every format." />
      <div className="stack">
        <Load from={campaigns}>
          {(page) => {
            if (!page.items.length) return <Empty title="No campaign to report on" />;
            const options = page.items.map((c) => [c.id, `${c.name}, ${short(c.created_at)}`] as const);
            const one = campaign || page.items[0]?.id || "";
            const rerun = page.items.find((c) => c.parent_id);
            const left = before || rerun?.parent_id || page.items[1]?.id || "";
            const right = after || rerun?.id || page.items[0]?.id || "";
            return (
              <div className="stack">
                <Panel title="Campaign"><div className="stack">
                  <Select label="Campaign" value={one} onChange={setCampaign} options={options} />
                  <Links path={`/reports/campaign/${one}`} ready />
                </div></Panel>
                <Panel title="Comparison">
                  {page.items.length < 2 ? <p className="muted">This needs a second campaign. Run one again after changing a rule.</p> : (
                    <div className="stack">
                      <div className="row"><Select label="Before" value={left} onChange={setBefore} options={options} /><Select label="After" value={right} onChange={setAfter} options={options} /></div>
                      {left === right ? <p className="muted">Choose two different campaigns.</p> : <Links path="/reports/compare" params={{ before: left, after: right }} ready={Boolean(left && right)} />}
                    </div>
                  )}
                </Panel>
              </div>
            );
          }}
        </Load>
        <Panel title="Single run">
          <Load from={runs}>
            {(page) => {
              const one = run || page.items[0]?.id || "";
              return !one ? <p className="muted">There is no run yet.</p> : (
                <div className="stack">
                  <Select label="Run" value={one} onChange={setRun} options={page.items.map((r) => [r.id, `${r.simulation_name} on ${r.host}, ${short(r.started_at)}`])} hint={page.total > page.items.length ? `The newest ${page.items.length} of ${page.total}. Older runs have a report link on their own page.` : undefined} />
                  <Links path={`/reports/run/${one}`} ready />
                </div>
              );
            }}
          </Load>
        </Panel>
      </div>
    </>
  );
}
