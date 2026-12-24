import { Link } from "react-router-dom";
import { post } from "../api";
import { Funnel } from "../charts";
import { percent, seconds, show, words } from "../format";
import { useAction, useApi, useApp, useRole } from "../hooks";
import type { EventDetail, Explanation, Metrics, Origin, SyntheticOptions, VerdictName } from "../types";
import { Check, Code, Dialog, Facts, Input, Load, OriginTag, Stat, Time } from "../ui";

export function OriginSwitch() {
  const { origin, setOrigin, meta } = useApp();
  return (
    <fieldset className="segmented">
      <legend className="sr">Data origin</legend>
      {(["synthetic", "lab"] as Origin[]).map((o) => (
        <label key={o}>
          <input type="radio" name="origin" checked={origin === o} onChange={() => setOrigin(o)} />
          <span>{o === "synthetic" ? "Synthetic data" : "Lab data"}{meta && <small> {meta.runs[o]}</small>}</span>
        </label>
      ))}
    </fieldset>
  );
}

export const NO_FAULTS: SyntheticOptions = {
  drop_feeds: [], rename_binary: false, alert_delay_seconds: 0, duplicate_alerts: 0, suppress_alerts: false,
  stray_alert: false, noise: 12, clock_skew_seconds: 0, fail_execution: false,
  program_error: false, blocked: false, bare_alerts: false,
};

export function describeFaults(options: Partial<SyntheticOptions>): string[] {
  const o = { ...NO_FAULTS, ...options };
  return [
    o.fail_execution && "execution fails",
    o.program_error && "program ends with an error",
    o.blocked && "blocked by a control",
    o.drop_feeds.length > 0 && `${o.drop_feeds.includes("*") ? "all telemetry" : o.drop_feeds.join(", ")} dropped`,
    o.rename_binary && "renamed binary",
    o.suppress_alerts && "alerts suppressed",
    o.alert_delay_seconds > 0 && `alerts ${seconds(o.alert_delay_seconds)} late`,
    o.duplicate_alerts > 0 && `${o.duplicate_alerts} duplicate alerts`,
    o.stray_alert && "unrelated alert",
    o.bare_alerts && "alerts name no process",
    o.clock_skew_seconds !== 0 && `clock ${o.clock_skew_seconds > 0 ? "+" : ""}${o.clock_skew_seconds} s`,
  ].filter((t): t is string => Boolean(t));
}

/** Deliberate faults of the synthetic pipeline, so that each kind of verdict can be provoked. */
export function Faults({ value, onChange, feeds }: {
  value: SyntheticOptions; onChange: (value: SyntheticOptions) => void; feeds: string[];
}) {
  const set = (part: Partial<SyntheticOptions>) => onChange({ ...value, ...part });
  const number = (text: string) => (text === "" ? 0 : Number(text));
  const toggle = (feed: string, on: boolean) =>
    set({ drop_feeds: on ? [...value.drop_feeds, feed] : value.drop_feeds.filter((f) => f !== feed) });
  return (
    <div className="stack">
      <fieldset className="group">
        <legend>Telemetry</legend>
        <Check label="Deliver no telemetry at all" checked={value.drop_feeds.includes("*")} onChange={(on) => set({ drop_feeds: on ? ["*"] : [] })} />
        {feeds.map((f) => (
          <Check key={f} label={<>Drop <code>{f}</code></>} checked={value.drop_feeds.includes(f)} disabled={value.drop_feeds.includes("*")} onChange={(on) => toggle(f, on)} />
        ))}
        <Check label="Run the program under another file name" hint="Defeats rules that look at the file name only. Applies to steps the definition marks as renamable." checked={value.rename_binary} onChange={(v) => set({ rename_binary: v })} />
        <Check label="The simulation does not start" checked={value.fail_execution} onChange={(v) => set({ fail_execution: v })} />
        <Check label="The program starts, but ends with an error" checked={value.program_error} onChange={(v) => set({ program_error: v })} />
        <Check label="Microsoft Defender blocks the program" hint="Windows simulations only. The error is the same; only Defender's own record turns it into prevention." checked={value.blocked} onChange={(v) => set({ blocked: v })} />
      </fieldset>
      <fieldset className="group">
        <legend>Alerts</legend>
        <Check label="The SIEM raises no alert" checked={value.suppress_alerts} onChange={(v) => set({ suppress_alerts: v })} />
        <Check label="Alerts name no process, user or event" hint="As from a SIEM that forwards only host, time and rule. Such an alert cannot confirm a detection." checked={value.bare_alerts} onChange={(v) => set({ bare_alerts: v })} />
        <Check label="Add an alert about unrelated activity" checked={value.stray_alert} onChange={(v) => set({ stray_alert: v })} />
        <div className="row">
          <Input label="Alert delay (seconds)" type="number" min={0} max={86400} value={String(value.alert_delay_seconds)} onChange={(v) => set({ alert_delay_seconds: number(v) })} />
          <Input label="Duplicate alerts" type="number" min={0} max={20} value={String(value.duplicate_alerts)} onChange={(v) => set({ duplicate_alerts: number(v) })} />
        </div>
      </fieldset>
      <div className="row">
        <Input label="Benign noise events" type="number" min={0} max={500} value={String(value.noise)} onChange={(v) => set({ noise: number(v) })} />
        <Input label="Host clock error (seconds)" type="number" min={-86400} max={86400} value={String(value.clock_skew_seconds)} onChange={(v) => set({ clock_skew_seconds: number(v) })} />
      </div>
    </div>
  );
}

export function MetricsPanel({ metrics, link }: { metrics: Metrics; link: (v: VerdictName) => string }) {
  return (
    <>
      <div className="hero">
        <div className="hero-figure">
          <b>{percent(metrics.detection_rate)}</b>
          <span>detected, {metrics.detected} of {metrics.judged} that could be judged</span>
        </div>
        <Funnel metrics={metrics} link={link} />
      </div>
      <div className="stats inline">
        <Stat label="Telemetry complete" value={percent(metrics.telemetry_rate)} note={`${metrics.judged} of ${metrics.observed} that ran`} />
        <Stat label="Median time to alert" value={seconds(metrics.median_latency_seconds)} />
        <Stat label="Mean alert quality" value={metrics.mean_quality ?? "-"} note="of 100" />
      </div>
    </>
  );
}

/** The decision tree of a Sigma rule for one event. */
export function ExplanationTree({ node }: { node: Explanation }) {
  return <ul className="tree"><Node node={node} /></ul>;
}

function Node({ node }: { node: Explanation }) {
  const state = <i className={node.matched ? "yes" : "no"}>{node.matched ? "true" : "false"}</i>;
  if (node.kind === "item") {
    const wanted = (node.expected ?? []).slice(0, 4);
    const more = (node.expected_total ?? 0) - wanted.length;
    return (
      <li>
        <div className="tree-row">
          {state}
          <code>{node.label}</code>
          <span>{wanted.map((e) => <code key={e}>{e}</code>)}
            {more > 0 && <small>and {more} more</small>}</span>
        </div>
        <div className="tree-actual">
          {node.reason === "field_absent" ? "The event has no such field" : <>Event: <code>{show(node.actual)}</code></>}
          {node.source_field && node.source_field !== node.field && <small> from {node.source_field}</small>}
        </div>
      </li>
    );
  }
  const label = { and: "all of these", or: "one of these", not: "not", selection: `selection ${node.label}`, group: `alternative ${node.label}` }[node.kind] ?? node.label;
  return (
    <li>
      <div className="tree-row">{state}<b>{label}</b></div>
      {node.children && <ul>{node.children.map((c, i) => <Node key={i} node={c} />)}</ul>}
    </li>
  );
}

export function EventDialog({ id, onClose }: { id: string; onClose: () => void }) {
  if (!useRole("analyst")) {
    return <Dialog title="Event" onClose={onClose}><p>Raw evidence requires an analyst or administrator in this project.</p></Dialog>;
  }
  return <RawEvent id={id} onClose={onClose} />;
}

function RawEvent({ id, onClose }: { id: string; onClose: () => void }) {
  const event = useApi<EventDetail>(`/events/${id}`);
  return (
    <Dialog title="Event" onClose={onClose} wide>
      <Load from={event}>
        {(e) => (
          <div className="stack">
            <p><OriginTag origin={e.data_origin} /></p>
            <Facts items={[
              ["Event time", <Time key="t" value={e.timestamp} />],
              ["Ingested", <Time key="i" value={e.ingested_at} />],
              ["Host", e.host],
              ["Source", `${e.source}${e.service ? `, ${e.service}` : ""}`],
              ["Categories", e.categories.join(", ") || "-"],
              ["Parser", `${e.parser} ${e.parser_version}`],
              ["Id", <code key="id">{e.id}</code>],
            ]} />
            <h3>Fields, as Sigma rules see them</h3>
            <div className="table-wrap"><table className="kv"><tbody>
              {Object.entries(e.fields).map(([k, v]) => <tr key={k}><th scope="row">{k}</th><td><code>{show(v)}</code></td></tr>)}
            </tbody></table></div>
            <details><summary>Normalised record</summary><Code>{JSON.stringify(e.ecs, null, 2)}</Code></details>
            <details><summary>Raw record</summary><Code>{JSON.stringify(e.raw, null, 2)}</Code></details>
          </div>
        )}
      </Load>
    </Dialog>
  );
}

export function useSyntheticRun(onDone: (id: string) => void) {
  return useAction(async (simulation: string, host: string, seed: number, options: SyntheticOptions) => {
    const run = await post<{ id: string }>("/runs/synthetic", { simulation_id: simulation, host, seed, options });
    onDone(run.id);
  });
}

export function RunState({ status, reason }: { status: string; reason?: string }) {
  return <span className={`state state-${status}`} title={reason || undefined}>{words(status)}</span>;
}

export function SimulationLink({ id, name }: { id: string; name?: string }) {
  return <Link to={`/simulations/${id}`}>{name ?? id}</Link>;
}
