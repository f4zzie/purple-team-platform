import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { finished, isOpen, post } from "../api";
import { percent, plural, seconds, words } from "../format";
import { useAction, useApi, useApp, useParam, usePolling, useRole, useTitle } from "../hooks";
import type { CampaignDetail, CampaignListItem, Change, Comparison, Job, Page, Side } from "../types";
import { Button, Dialog, Empty, ErrorBox, Facts, Input, Load, OriginTag, PageHead, Pager, Panel, Select, Table, Technique, Time } from "../ui";
import { Chain, chainOf, Verdict } from "../verdict";
import { describeFaults, MetricsPanel, SimulationLink } from "./shared";

const LIMIT = 50;

export function Campaigns() {
  useTitle("Campaigns");
  const [offset, setOffset] = useParam("offset", "0");
  const list = useApi<Page<CampaignListItem>>("/campaigns", { limit: LIMIT, offset: Number(offset) });
  return (
    <>
      <PageHead title="Campaigns" lead="A set of simulations with a fixed seed. Run it again after a change, then compare.">
        <Link className="btn plain" to="/campaigns/compare">Compare two campaigns</Link>
      </PageHead>
      <Load from={list}>
        {(page) => page.total === 0 ? <Empty title="No campaign yet">Select simulations under <Link to="/simulations">Simulations</Link> and run them together.</Empty> : (
          <>
            <Table label="Campaigns" head={["Campaign", "Detected", "Not judged", "Median time to alert", "Runs", "Created"]}>
              {page.items.map((c) => (
                <tr key={c.id}>
                  <td><Link to={`/campaigns/${c.id}`}>{c.name}</Link><small>{c.data_origin === "synthetic" ? "Synthetic data" : "Lab data"}{c.parent_id && ", re-run"}</small></td>
                  <td><b>{percent(c.metrics.detection_rate)}</b><small>{c.metrics.detected} of {c.metrics.judged} judged</small></td>
                  <td>{c.metrics.expectations - c.metrics.judged}</td>
                  <td>{seconds(c.metrics.median_latency_seconds)}</td>
                  <td>{c.runs}</td>
                  <td className="nowrap"><Time value={c.created_at} /><small>{c.created_by}</small></td>
                </tr>
              ))}
            </Table>
            <Pager total={page.total} limit={LIMIT} offset={Number(offset)} onChange={(o) => setOffset(String(o))} />
          </>
        )}
      </Load>
    </>
  );
}

export function CampaignPage() {
  const { id = "" } = useParams();
  const data = useApi<CampaignDetail>(`/campaigns/${id}`);
  const [again, setAgain] = useState(false);
  const analyst = useRole("analyst");
  useTitle(data.data?.name ?? "Campaign");
  usePolling(isOpen(data.data?.job), data.reload, 1.5);
  return (
    <Load from={data}>
      {(c) => (
        <>
          <PageHead title={c.name} lead={c.description}>
            {analyst && <Button look="primary" onClick={() => setAgain(true)}>Run again</Button>}
            {c.parent_id && <Link className="btn plain" to={`/campaigns/compare?before=${c.parent_id}&after=${c.id}`}>Compare with the original</Link>}
            <a className="btn plain" href={`/api/v1/reports/campaign/${c.id}`} target="_blank" rel="noreferrer">Report</a>
          </PageHead>
          <div className="stack">
            {c.job && isOpen(c.job) && <p className="info-box" role="status">{c.job.done} of {plural(c.job.total, "run")} done. The figures below are not complete yet; this page refreshes by itself.</p>}
            {c.job?.state === "failed" && <p className="error-box" role="alert">The campaign stopped after {plural(c.job.done, "run")}: {c.job.error} The figures below are not complete.</p>}
            <Facts items={[
              ["Data", <OriginTag key="o" origin={c.data_origin} />],
              ["Created", <Time key="t" value={c.created_at} />],
              ["By", c.created_by],
              ["Seed", String(c.seed)],
              ["Open suggestions", String(c.open_suggestions)],
              c.reruns.length > 0 && ["Re-runs", <>{c.reruns.map((r) => (
                <div key={r.id}><Link to={`/campaigns/${r.id}`}>{r.name}</Link> (<Link to={`/campaigns/compare?before=${c.id}&after=${r.id}`}>compare</Link>)</div>))}</>],
            ]} />
            <Panel title="Where detection breaks"><MetricsPanel metrics={c.metrics} link={(v) => `#${v}`} /></Panel>
            <Panel title="Results" flush>
              <Table label="Results" head={["Verdict", "Chain", "Simulation", "Technique", "Why", "Time to alert"]}>
                {c.verdicts.map((v, i) => {
                  const faults = describeFaults(v.options);
                  const first = c.verdicts.findIndex((w) => w.verdict === v.verdict) === i;
                  return (
                    <tr key={v.id} id={first ? v.verdict : undefined}>
                      <td><Verdict name={v.verdict} to={`/runs/${v.run_id}`} /></td>
                      <td><Chain links={chainOf(v.verdict)} size="small" /></td>
                      <td><SimulationLink id={v.simulation_id} />{faults.length > 0 && <small>Injected: {faults.join(", ")}</small>}</td>
                      <td><Technique id={v.technique} /></td>
                      <td className="prose">{v.summary}</td>
                      <td className="num">{seconds(v.latency_seconds)}</td>
                    </tr>
                  );
                })}
              </Table>
            </Panel>
          </div>
          {again && <Rerun c={c} onClose={() => setAgain(false)} />}
        </>
      )}
    </Load>
  );
}

function Rerun({ c, onClose }: { c: CampaignDetail; onClose: () => void }) {
  const navigate = useNavigate();
  const { notify } = useApp();
  const [name, setName] = useState(`${c.name} (re-run)`);
  const run = useAction(async () => {
    const created = await post<{ id: string; job: Job }>(`/campaigns/${c.id}/rerun`, { name });
    await finished(created.job);
    notify("The campaign ran again");
    navigate(`/campaigns/compare?before=${c.id}&after=${created.id}`);
  });
  return (
    <Dialog title="Run again" onClose={onClose}>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); void run.run(); }}>
        <p>The same {plural(c.items.length, "simulation")}, faults and seed, judged with the rules that are enabled now. Any difference comes from the rules.</p>
        <Input label="Name" value={name} onChange={setName} required maxLength={300} />
        <ErrorBox error={run.error} />
        <div className="actions end"><Button onClick={onClose}>Cancel</Button><Button look="primary" type="submit" busy={run.busy}>Run and compare</Button></div>
      </form>
    </Dialog>
  );
}

const CHANGE: Record<Change, string> = { improved: "Improved", regressed: "Regressed", changed: "Other reason", removed: "Removed", added: "Added", unchanged: "Unchanged" };

export function Compare() {
  useTitle("Compare campaigns");
  const [before, setBefore] = useParam("before");
  const [after, setAfter] = useParam("after");
  const list = useApi<Page<CampaignListItem>>("/campaigns", { limit: 200 });
  const ready = before !== "" && after !== "" && before !== after;
  const result = useApi<Comparison>(ready ? "/campaigns/compare" : null, { before, after });
  const options = [["", "Choose a campaign"], ...(list.data?.items ?? []).map((c) => [c.id, `${c.name}, ${c.created_at.slice(0, 16).replace("T", " ")}`] as const)] as const;
  const report = `/api/v1/reports/compare?before=${before}&after=${after}`;
  return (
    <>
      <PageHead title="Compare campaigns" lead="What a change of the rules did to the verdicts.">
        {ready && result.data && <><a className="btn plain" href={report} target="_blank" rel="noreferrer">Report</a><a className="btn plain" href={`${report}&format=csv`}>CSV</a></>}
      </PageHead>
      <div className="stack">
        <ErrorBox error={list.error} retry={list.reload} />
        <div className="filters">
          <Select label="Before" value={before} onChange={setBefore} options={options} />
          <Select label="After" value={after} onChange={setAfter} options={options} />
          <Button disabled={!ready} onClick={() => { const old = before; setBefore(after); setTimeout(() => setAfter(old)); }}>Swap</Button>
        </div>
        {!ready ? <Empty title={before && before === after ? "Choose two different campaigns" : "Choose two campaigns"} /> : <Load from={result}>{(c) => <Difference c={c} />}</Load>}
      </div>
    </>
  );
}

function Difference({ c }: { c: Comparison }) {
  const [all, setAll] = useState(false);
  const rows = all ? c.items : c.items.filter((i) => i.change !== "unchanged");
  const delta = c.before.detection_rate !== null && c.after.detection_rate !== null ? Math.round((c.after.detection_rate - c.before.detection_rate) * 100) : null;
  return (
    <div className="stack">
      <Panel>
        <div className="versus">
          <div><span>Before</span><b>{percent(c.before.detection_rate)}</b><small>{c.before.detected} of {c.before.judged} judged</small><Link to={`/campaigns/${c.before.id}`}>{c.before.name}</Link></div>
          <div className={delta === null || delta === 0 ? "delta" : delta > 0 ? "delta up" : "delta down"}>
            <b>{delta === null ? "-" : `${delta > 0 ? "+" : ""}${delta}`}</b><small>points</small>
          </div>
          <div><span>After</span><b>{percent(c.after.detection_rate)}</b><small>{c.after.detected} of {c.after.judged} judged</small><Link to={`/campaigns/${c.after.id}`}>{c.after.name}</Link></div>
        </div>
        <p className={c.same_setup ? "muted" : "warn-box"}>
          {c.same_setup ? "Both campaigns used the same simulations, faults and seed, so the difference comes from the rules."
            : "The campaigns differ in simulations, faults or seed. The difference may not come from the rules alone."}
        </p>
      </Panel>
      <Panel title="Changed expectations" flush aside={
        <span className="panel-tools">{(Object.keys(CHANGE) as Change[]).filter((k) => c.changes[k] > 0).map((k) => <span key={k}>{CHANGE[k]} <b>{c.changes[k]}</b></span>)}
          <Button look="quiet" onClick={() => setAll(!all)}>{all ? "Only changes" : "Show all"}</Button></span>}>
        {rows.length === 0 ? <Empty title="No verdict changed" /> : (
          <Table label="Changed expectations" head={["Change", "Simulation", "Technique", "Before", "After"]}>
            {rows.map((i) => (
              <tr key={`${i.simulation_id}-${i.expectation_id}-${i.before?.run_id ?? i.after?.run_id}`}>
                <td><span className={`change ${i.change}`}>{CHANGE[i.change]}</span></td>
                <td><SimulationLink id={i.simulation_id} /><small>{i.description}</small></td>
                <td><Technique id={i.technique} /></td>
                <td className="prose"><SideCell side={i.before} /></td>
                <td className="prose"><SideCell side={i.after} /></td>
              </tr>
            ))}
          </Table>
        )}
      </Panel>
      <Panel title="Figures" flush>
        <Table label="Figures" head={["Figure", "Before", "After"]}>
          <tr><td>Telemetry complete</td><td>{percent(c.before.telemetry_rate)}</td><td>{percent(c.after.telemetry_rate)}</td></tr>
          <tr><td>Median time to alert</td><td>{seconds(c.before.median_latency_seconds)}</td><td>{seconds(c.after.median_latency_seconds)}</td></tr>
          <tr><td>Mean alert quality</td><td>{c.before.mean_quality ?? "-"}</td><td>{c.after.mean_quality ?? "-"}</td></tr>
        </Table>
      </Panel>
    </div>
  );
}

function SideCell({ side }: { side: Side | null }) {
  if (!side) return <span className="muted">{words("not part of it")}</span>;
  return <><Verdict name={side.verdict} to={`/runs/${side.run_id}`} /><small>{side.summary}</small></>;
}
