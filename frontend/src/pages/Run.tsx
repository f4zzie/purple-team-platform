import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { finished, isOpen, post } from "../api";
import { Timeline } from "../charts";
import { plural, seconds, words } from "../format";
import { useAction, useApi, useApp, usePolling, useRole, useTitle } from "../hooks";
import type { Failure, Job, RuleFinding, RunAlert, RunDetail, TelemetryCheck, VerdictDetail } from "../types";
import { Button, Dialog, Empty, ErrorBox, Facts, Load, OriginTag, PageHead, Panel, Table, Technique, Time } from "../ui";
import { Chain, EXECUTION, VerdictIcon, VERDICTS } from "../verdict";
import { describeFaults, EventDialog, ExplanationTree, RunState, SimulationLink } from "./shared";
import { SuggestionCard } from "./Suggestions";

const WAITING = ["queued", "sent", "running"];

export function RunPage() {
  const { id = "" } = useParams();
  const run = useApi<RunDetail>(`/runs/${id}`);
  useTitle(run.data ? `Run: ${run.data.simulation_name}` : "Run");
  const waiting = run.data !== undefined && WAITING.includes(run.data.status) && run.data.mode === "agent";
  const judging = isOpen(run.data?.job);
  usePolling(waiting || judging, run.reload, judging ? 1 : 5);
  return <Load from={run}>{(r) => <Content r={r} reload={run.reload} />}</Load>;
}

function Content({ r, reload }: { r: RunDetail; reload: () => void }) {
  const analyst = useRole("analyst");
  const { notify } = useApp();
  const [event, setEvent] = useState("");
  const [alert, setAlert] = useState<RunAlert>();
  const act = useAction(async (path: string, text: string) => {
    const { job } = await post<{ job: Job | null }>(`/runs/${r.id}/${path}`);
    try {
      await finished(job);
      notify(text);
    } finally {
      reload();
    }
  });
  const pull = useAction(async () => {
    const { job } = await post<{ job: Job }>(`/runs/${r.id}/wazuh`);
    const got = (await finished(job))?.result;
    notify(`Wazuh delivered ${plural(got?.events ?? 0, "new event")} and ${plural(got?.alerts ?? 0, "new alert")}`);
    reload();
  });
  const waiting = WAITING.includes(r.status);
  const faults = describeFaults(r.options);
  const agentMode = typeof r.options.agent_mode === "string" ? r.options.agent_mode : "";
  const select = (kind: "event" | "alert", id: string) =>
    kind === "event" ? setEvent(id) : setAlert(r.alerts.find((a) => a.id === id));
  return (
    <>
      <PageHead title={r.simulation_name} lead={r.simulation.description}>
        {analyst && r.mode === "external" && r.status === "running" && <Button look="primary" busy={act.busy} onClick={() => void act.run("finish", "Window closed and judged")}>Finish run</Button>}
        {analyst && (r.status === "running" || r.status === "queued") && <Button busy={act.busy} onClick={() => void act.run("cancel", "Cancelled")}>Cancel run</Button>}
        {analyst && !waiting && <Button busy={act.busy} onClick={() => void act.run("evaluate", "Judged again from the stored evidence")}>Evaluate again</Button>}
        {analyst && r.data_origin === "lab" && ["completed", "failed", "timeout"].includes(r.status) && <Button busy={pull.busy} onClick={() => void pull.run()}>Fetch from Wazuh</Button>}
        <a className="btn plain" href={`/api/v1/reports/run/${r.id}`} target="_blank" rel="noreferrer">Report</a>
      </PageHead>
      <div className="stack">
        <ErrorBox error={act.error ?? pull.error} />
        <Facts items={[
          ["Data", <OriginTag key="o" origin={r.data_origin} />],
          ["Technique", <Technique key="t" id={r.simulation.technique} name={r.simulation.technique_name} />],
          ["Host", r.host],
          ["Status", <RunState key="s" status={r.status} />],
          r.execution !== null && ["Execution", EXECUTION[r.execution]],
          ["Started", <Time key="a" value={r.started_at} />],
          ["Ended", <Time key="b" value={r.ended_at} />],
          ["Marker", <code key="m">{r.marker}</code>],
          r.clock_skew_seconds !== null && ["Host clock", `${r.clock_skew_seconds > 0 ? "+" : ""}${r.clock_skew_seconds} s, corrected`],
          r.campaign_id !== null && ["Campaign", <Link key="c" to={`/campaigns/${r.campaign_id}`}>{r.campaign_name}</Link>],
          ["Definition", <SimulationLink key="d" id={r.simulation_id} />],
          faults.length > 0 && ["Injected faults", faults.join(", ")],
          agentMode !== "" && ["Agent mode", words(agentMode)],
          ["Started by", r.created_by],
        ]} />
        {r.status_reason && <p className="warn-box">{r.status_reason}</p>}
        {waiting && r.mode === "external" && (
          <div className="info-box">
            <strong>The window is open.</strong> Perform the behaviour on {r.host} now. Put <code>{r.marker}</code> into the command line if you can:
            events that carry it are linked with certainty. Then finish the run and send the telemetry.
          </div>
        )}
        {waiting && r.mode === "agent" && <p className="info-box" role="status">Waiting for the agent. This page refreshes by itself.</p>}

        {isOpen(r.job) && <p className="info-box" role="status">This run is being judged{r.verdict !== null && " again"}. This page refreshes by itself.</p>}
        {r.job?.state === "failed" && !act.error && !pull.error && <p className="error-box" role="alert">Judging this run failed: {r.job.error}</p>}

        {r.verdicts.map((v) => <VerdictCard key={v.id} v={v} onEvent={setEvent} />)}

        {r.started_at && !waiting && (r.events.length > 0 || r.alerts.length > 0) && (
          <Panel title="Timeline"><Timeline run={r} onSelect={select} /></Panel>
        )}
        <Findings r={r} />
        {r.suggestions.length > 0 && (
          <section className="stack">
            <h2>Suggestions for this run</h2>
            {r.suggestions.map((s) => <SuggestionCard key={s.id} s={s} onChange={reload} onEvent={setEvent} />)}
          </section>
        )}
        {!waiting && <Evidence r={r} onEvent={setEvent} onAlert={setAlert} />}
        <details className="panel">
          <summary>Steps of this run ({r.steps.length})</summary>
          <Table label="Steps" head={["Time", "Step", "Result", "Detail"]}>
            {r.steps.map((s, i) => <tr key={i}><td className="nowrap"><Time value={s.at} /></td><td>{words(s.name)}</td><td>{s.status}</td><td className="prose">{s.detail}</td></tr>)}
          </Table>
        </details>
      </div>
      {event && <EventDialog id={event} onClose={() => setEvent("")} />}
      {alert && <AlertDialog alert={alert} onClose={() => setAlert(undefined)} onEvent={(id) => { setAlert(undefined); setEvent(id); }} />}
    </>
  );
}

function VerdictCard({ v, onEvent }: { v: VerdictDetail; onEvent: (id: string) => void }) {
  const info = VERDICTS[v.verdict];
  return (
    <section className={`panel verdict-card edge-${info.tone}`} aria-label={`Verdict: ${info.label}`}>
      <div className="verdict-title">
        <VerdictIcon name={v.verdict} />
        <div>
          <h2>{info.label}</h2>
          <span className="muted">{v.description}</span>
        </div>
      </div>
      <p className="summary">{v.summary}</p>
      <Chain links={v.chain} />
      {(v.latency_seconds !== null || v.quality) && (
        <div className="stats inline">
          {v.latency_seconds !== null && <div className="stat"><span>Time to alert</span><b>{seconds(v.latency_seconds)}</b><small>limit {seconds(v.max_latency_seconds)}</small></div>}
          {v.quality && (
            <div className="stat"><span>Alert quality</span><b>{v.quality.score}</b>
              <small>{Object.entries(v.quality.components).map(([k, c]) => `${words(k).toLowerCase()} ${c.points}/${c.max}`).join(", ")}</small>
            </div>
          )}
        </div>
      )}
      {v.notes.length > 0 && <ul className="notes">{v.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
      {v.flags.length > 0 && <p className="flags">{v.flags.map((f) => <span key={f} className="tag">{words(f)}</span>)}</p>}
      {v.telemetry.length > 0 && (
        <>
          <h3>Expected telemetry</h3>
          <ul className="checks">{v.telemetry.map((t) => <Telemetry key={t.id} t={t} onEvent={onEvent} />)}</ul>
        </>
      )}
      {v.rules.length > 0 && (
        <>
          <h3>Rules replayed over the stored events</h3>
          <ul className="checks">{v.rules.map((f) => <Finding key={f.rule_id} f={f} onEvent={onEvent} />)}</ul>
        </>
      )}
    </section>
  );
}

const CHECK: Record<TelemetryCheck["status"], string> = {
  satisfied: "Found", too_few: "Too few", absent: "Source active, event absent", feed_silent: "Source silent",
};

function Telemetry({ t, onEvent }: { t: TelemetryCheck; onEvent: (id: string) => void }) {
  return (
    <li>
      <div className="check-line">
        <i className={t.status === "satisfied" ? "yes" : t.required ? "no" : "maybe"}>{CHECK[t.status]}</i>
        <span><b>{t.description}</b><small><code>{t.feed}</code>, {t.found} of {t.needed} needed{t.method && `, linked by ${t.method.replaceAll("_", " ")} (confidence ${t.confidence})`}
          {t.status !== "satisfied" && `, ${plural(t.feed_events, "event")} from this source in the window`}</small></span>
        <EventLinks ids={t.event_ids} onEvent={onEvent} />
      </div>
      {t.closest.length > 0 && <div className="indent"><p>The closest event differs here:</p><Failures items={t.closest} /></div>}
    </li>
  );
}

function EventLinks({ ids, onEvent }: { ids: string[]; onEvent: (id: string) => void }) {
  return (
    <span className="event-links">
      {ids.slice(0, 3).map((id, i) => <Button key={id} look="quiet" onClick={() => onEvent(id)}>Event {i + 1}</Button>)}
      {ids.length > 3 && <small>and {ids.length - 3} more</small>}
    </span>
  );
}

const OUTCOME: Record<RuleFinding["outcome"], string> = {
  matched: "Matches", failed: "Does not match", different_behaviour: "Describes other behaviour", logsource_absent: "Reads a source this run lacks",
};

function Finding({ f, onEvent }: { f: RuleFinding; onEvent: (id: string) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <li>
      <div className="check-line">
        <i className={f.outcome === "matched" ? "yes" : f.outcome === "failed" ? "no" : "maybe"}>{OUTCOME[f.outcome]}</i>
        <span><b><Link to={`/rules/${f.rule_id}`}>{f.title}</Link></b>
          <small>version {f.version}, {f.enabled ? "enabled" : "disabled"} at the time of the run{f.relation === "expected" && ", named by the simulation"}{f.relation === "parent" && ", tagged with the parent technique"}</small></span>
        <span className="event-links">
          {f.event_id && <Button look="quiet" onClick={() => onEvent(f.event_id ?? "")}>Event</Button>}
          {f.explanation && <Button look="quiet" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? "Hide logic" : "Show logic"}</Button>}
        </span>
      </div>
      {f.failures.length > 0 && <div className="indent"><Failures items={f.failures} /></div>}
      {open && f.explanation && <div className="indent"><ExplanationTree node={f.explanation} /></div>}
    </li>
  );
}

function Failures({ items }: { items: Failure[] }) {
  return (
    <table className="failures">
      <thead><tr><th scope="col">Condition</th><th scope="col">Rule wants</th><th scope="col">Event has</th></tr></thead>
      <tbody>
        {items.map((f, i) => (
          <tr key={i}>
            <td><code>{f.item}</code>{f.selection && <small>in {f.selection}</small>}</td>
            <td>{f.reason === "excluded_by_filter" && <span>nothing of: </span>}{f.expected.slice(0, 3).map((e) => <code key={e}>{e}</code>)}{f.expected_total > Math.min(3, f.expected.length) && <small>and {f.expected_total - Math.min(3, f.expected.length)} more</small>}</td>
            <td>{f.reason === "field_absent" ? <em>no such field</em> : <code>{String(f.actual)}</code>}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Findings({ r }: { r: RunDetail }) {
  const duplicates = r.findings.duplicates ?? [];
  const incorrect = r.findings.incorrect ?? [];
  const blocks = r.findings.blocks ?? [];
  if (!duplicates.length && !incorrect.length && !blocks.length) return null;
  return (
    <Panel title="Findings">
      <ul className="notes">
        {blocks.map((b) => (
          <li key={b.event_id}><b>{b.control}</b>: {b.detail}. {b.confirmed ? `Belongs to this run, linked by ${b.method.replaceAll("_", " ")}.` : "Not proven to belong to this run or to have stopped it."}</li>
        ))}
        {duplicates.map((d) => <li key={d.first_alert_id}><b>{d.rule_name}</b> raised {plural(d.duplicate_ids.length, "duplicate alert")} for the same entity.</li>)}
        {incorrect.map((i) => <li key={i.alert_id}><b>{i.rule_name}</b>: {i.detail}</li>)}
      </ul>
    </Panel>
  );
}

function Evidence({ r, onEvent, onAlert }: { r: RunDetail; onEvent: (id: string) => void; onAlert: (a: RunAlert) => void }) {
  const [all, setAll] = useState(false);
  const evidence = new Set(r.verdicts.flatMap((v) => v.event_ids));
  const linked = r.events.filter((e) => e.method !== "host_window" || evidence.has(e.id));
  const events = all ? r.events : linked;
  return (
    <>
      <Panel title="Alerts" flush aside={<span className="muted">{r.alerts.length}</span>}>
        {r.alerts.length === 0 ? <Empty title="No alert is linked to this run" /> : (
          <Table label="Alerts" head={["Time", "Alert", "Severity", "Techniques", "Role"]}>
            {r.alerts.map((a) => (
              <tr key={a.id}>
                <td className="nowrap"><Time value={a.timestamp} /></td>
                <td><Button look="quiet" className="linklike" onClick={() => onAlert(a)}>{a.rule_name}</Button><small>{a.rule_ref}</small></td>
                <td>{a.severity}</td>
                <td>{a.techniques.join(", ") || "none"}</td>
                <td>{words(a.role)}</td>
              </tr>
            ))}
          </Table>
        )}
      </Panel>
      <Panel title="Events" flush aside={r.events_total > linked.length &&
        <Button look="quiet" onClick={() => setAll(!all)}>{all ? "Show only events tied to the run or used as evidence" : `Show all ${r.events_total} of the window`}</Button>}>
        {events.length === 0 ? <Empty title={r.events.length ? "No event is tied to the run by marker or process" : "No event arrived from this host in the window"} /> : (
          <Table label="Events" head={["Time", "Event", "Source", "Linked by"]}>
            {events.map((e) => (
              <tr key={e.id}>
                <td className="nowrap"><Time value={e.timestamp} /></td>
                <td><Button look="quiet" className="linklike mono" onClick={() => onEvent(e.id)}>{e.summary || e.id}</Button><small>{e.categories.join(", ") || e.service}</small></td>
                <td>{e.source}</td>
                <td>{e.method.replaceAll("_", " ")}<small>confidence {e.confidence}{e.outside_window && ", outside the window"}</small></td>
              </tr>
            ))}
          </Table>
        )}
        {all && r.events_total > r.events.length && <p className="pager">The first {r.events.length} of {r.events_total} are shown.</p>}
      </Panel>
    </>
  );
}

function AlertDialog({ alert: a, onClose, onEvent }: { alert: RunAlert; onClose: () => void; onEvent: (id: string) => void }) {
  return (
    <Dialog title={a.rule_name} onClose={onClose}>
      <Facts items={[
        ["Data", <OriginTag key="o" origin={a.data_origin} />],
        ["Time", <Time key="t" value={a.timestamp} />],
        ["Rule", <code key="r">{a.rule_ref}</code>],
        ["Severity", a.severity],
        ["Techniques", a.techniques.join(", ") || "none"],
        ["Role in this run", words(a.role)],
        ["Host", a.host],
        a.image !== null && ["Program", <code key="i">{a.image}</code>],
        a.pid !== null && ["Process id", String(a.pid)],
        a.user !== null && ["User", a.user],
      ]} />
      <div className="actions end">{a.event_ids.slice(0, 3).map((id) => <Button key={id} onClick={() => onEvent(id)}>Show the event</Button>)}</div>
    </Dialog>
  );
}

