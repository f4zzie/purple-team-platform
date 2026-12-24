import { useState } from "react";
import { useParams } from "react-router-dom";
import { patch, post } from "../api";
import { plural, time } from "../format";
import { useAction, useApi, useApp, useParam, useRole, useTitle } from "../hooks";
import type { BenchResult, Page, RuleDetail, RunRow } from "../types";
import { Button, Code, Diff, Empty, ErrorBox, Facts, Load, PageHead, Panel, Select, Table, Technique, TextArea, Time } from "../ui";
import { ExplanationTree } from "./shared";
import { ORIGIN } from "./Rules";

export function RulePage() {
  const { id = "" } = useParams();
  const rule = useApi<RuleDetail>(`/rules/${id}`);
  useTitle(rule.data?.title ?? "Rule");
  return <Load from={rule}>{(r) => <Content r={r} reload={rule.reload} />}</Load>;
}

function Content({ r, reload }: { r: RuleDetail; reload: () => void }) {
  const analyst = useRole("analyst");
  const { notify } = useApp();
  const [wanted, setWanted] = useParam("version", String(r.latest_version > r.active_version ? r.latest_version : r.active_version));
  const shown = r.versions.find((v) => String(v.number) === wanted) ?? r.versions[0];
  const change = useAction(async (body: { enabled?: boolean; active_version?: number }, text: string) => {
    await patch(`/rules/${r.id}`, body);
    notify(text);
    reload();
  });
  if (!shown) return <Empty title="This rule has no version" />;
  const pending = r.latest_version > r.active_version;
  return (
    <>
      <PageHead title={r.title} lead={r.description}>
        {analyst && (r.enabled
          ? <Button busy={change.busy} onClick={() => void change.run({ enabled: false }, "Rule disabled")}>Disable</Button>
          : <Button look="primary" busy={change.busy} onClick={() => void change.run({ enabled: true }, `Version ${r.active_version} enabled. It counts for runs from now on.`)}>Enable</Button>)}
      </PageHead>
      <div className="stack">
        <ErrorBox error={change.error} />
        {pending && <p className="info-box">Version {r.latest_version} is stored but not active. Version {r.active_version} still counts.</p>}
        <Facts items={[
          ["State", <span key="s" className={r.enabled ? "state state-on" : "state"}>{r.enabled ? "Enabled" : "Disabled"}</span>],
          ["Level", r.level], ["Status", r.status], ["Origin", ORIGIN[r.origin]],
          ["Log source", <code key="l">{r.logsource}</code>],
          ["Techniques", r.techniques.length ? <>{r.techniques.map((t) => <span key={t}><Technique id={t} /> </span>)}</> : "none"],
          ["Fields", r.field_names.join(", ") || "keywords only"],
          ["Author", r.author || "-"],
          r.falsepositives.length > 0 && ["False positives", r.falsepositives.join("; ")],
          (r.license !== "" || r.origin === "sigmahq") && ["Licence", r.license || "Detection Rule License 1.1"],
          ["Id", <code key="i">{r.id}</code>],
        ]} />
        {r.warnings.length > 0 && <ul className="warn-box">{r.warnings.map((w) => <li key={w}>{w}</li>)}</ul>}
        <Panel title="Versions" flush>
          <Table label="Versions" head={["Version", "Created", "By", "Note", ""]}>
            {r.versions.map((v) => (
              <tr key={v.number} className={v.number === shown.number ? "marked" : undefined}>
                <td>{v.number}{v.number === r.active_version && <small>active</small>}</td>
                <td className="nowrap"><Time value={v.created_at} /></td>
                <td>{v.created_by}</td>
                <td className="prose">{v.note || "-"}{v.suggestion_id && <small>from a suggestion</small>}</td>
                <td className="nowrap">
                  <Button look="quiet" onClick={() => setWanted(String(v.number))}>Show</Button>
                  {analyst && v.number !== r.active_version && <Button busy={change.busy} onClick={() => void change.run({ active_version: v.number }, `Version ${v.number} is active now`)}>Activate</Button>}
                </td>
              </tr>
            ))}
          </Table>
        </Panel>
        <Panel title={`Version ${shown.number}`}><Code label="Rule source">{shown.source}</Code></Panel>
        {r.versions.length > 1 && <Difference r={r} />}
        {analyst && <Bench key={shown.number} source={shown.source} />}
      </div>
    </>
  );
}

function Difference({ r }: { r: RuleDetail }) {
  const [a, setA] = useState(String(r.latest_version > r.active_version ? r.active_version : r.latest_version - 1));
  const [b, setB] = useState(String(r.latest_version));
  const diff = useApi<{ diff: string }>(`/rules/${r.id}/diff`, { a, b });
  const options = r.versions.map((v) => [String(v.number), `Version ${v.number}`] as const);
  return (
    <Panel title="Compare versions">
      <div className="stack">
        <div className="filters"><Select label="From" value={a} onChange={setA} options={options} /><Select label="To" value={b} onChange={setB} options={options} /></div>
        <Load from={diff}>{(d) => <Diff text={d.diff} />}</Load>
      </div>
    </Panel>
  );
}

/** Try a rule on stored or pasted events. Nothing is saved. */
export function Bench({ source }: { source: string }) {
  const [against, setAgainst] = useState("run");
  const [run, setRun] = useState("");
  const [platform, setPlatform] = useState("windows");
  const [text, setText] = useState("");
  const [result, setResult] = useState<BenchResult>();
  const runs = useApi<Page<RunRow>>("/runs", { limit: 100 });
  const usable = (runs.data?.items ?? []).filter((r) => r.status === "completed");
  const chosen = run || usable[0]?.id || "";
  const test = useAction(async () => {
    setResult(undefined);
    setResult(await post<BenchResult>("/rules/test", { source, against, platform, ...(against === "run" ? { run_id: chosen } : {}), ...(against === "text" ? { text } : {}) }));
  });
  return (
    <Panel title="Test bench">
      <div className="stack">
        <div className="filters">
          <Select label="Test against" value={against} onChange={(v) => { setAgainst(v); setResult(undefined); }} options={[["run", "The events of a run"], ["baseline", "The benign baseline"], ["text", "Pasted events"]]} />
          {against === "run" && <Select label="Run" value={chosen} onChange={setRun} options={usable.length ? usable.map((r) => [r.id, `${r.simulation_name}, ${time(r.started_at).slice(0, 16)}`]) : [["", "No completed run"]]} />}
          {against === "baseline" && <Select label="Platform" value={platform} onChange={setPlatform} options={[["windows", "Windows"], ["linux", "Linux"]]} />}
          <Button look="primary" busy={test.busy} disabled={(against === "run" && !chosen) || (against === "text" && !text.trim())} onClick={() => void test.run()}>Test rule</Button>
        </div>
        {against === "text" && <TextArea label="Events" value={text} onChange={setText} rows={8} hint="Windows or Sysmon JSON or XML, Wazuh JSON, or audit log lines." />}
        <ErrorBox error={test.error} />
        {result && (
          <div className="stack" role="status">
            <p><strong>{plural(result.matched, "match", "matches")}</strong> in {plural(result.applicable, "event")} of the rule's log source; {plural(result.events, "event")} in total.</p>
            {result.applicable === 0 && <p className="warn-box">None of the events comes from the rule's log source, so its logic was not tested.</p>}
            {result.results.map((e) => (
              <details key={e.event_id} className="bench-row">
                <summary><i className={e.matched ? "yes" : "no"}>{e.matched ? "Match" : "No match"}</i> <code>{e.summary}</code></summary>
                <ExplanationTree node={e.explanation} />
              </details>
            ))}
            {result.applicable > result.results.length && <p className="pager">{result.results.length} of {result.applicable} events are shown, matches first.</p>}
          </div>
        )}
      </div>
    </Panel>
  );
}
