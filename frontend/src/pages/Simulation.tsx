import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { post } from "../api";
import { isoToLocal, localToIso, seconds, show, words } from "../format";
import { useAction, useApi, useApp, useRole, useTitle } from "../hooks";
import type { Agent, Authorization, SimulationDetail, Target } from "../types";
import { Button, Code, Confirm, Dialog, Empty, ErrorBox, Facts, Input, Load, PageHead, Panel, Select, Table, Technique, Time } from "../ui";
import { Faults, NO_FAULTS, useSyntheticRun } from "./shared";

export function SimulationPage() {
  const { id = "" } = useParams();
  const data = useApi<SimulationDetail>(`/simulations/${encodeURIComponent(id)}`);
  useTitle(data.data?.name ?? "Simulation");
  return <Load from={data}>{(s) => <Content s={s} reload={data.reload} />}</Load>;
}

function Content({ s, reload }: { s: SimulationDetail; reload: () => void }) {
  const analyst = useRole("analyst");
  const { notify } = useApp();
  const [dialog, setDialog] = useState<"" | "synthetic" | "manual" | "agent" | "archive">("");
  const close = () => setDialog("");
  const archive = useAction(async () => {
    await post(`/simulations/${s.id}/archive`);
    notify("Archived. Past runs keep their definition.");
    close();
    reload();
  });
  return (
    <>
      <PageHead title={s.name} lead={s.description}>
        {analyst && !s.archived && (
          <>
            {s.synthetic && <Button look="primary" onClick={() => setDialog("synthetic")}>Run synthetically</Button>}
            <Button onClick={() => setDialog("manual")}>Record a manual run</Button>
            {s.lab_agent && <Button onClick={() => setDialog("agent")}>Run on an agent</Button>}
            {s.origin === "custom" && <Button look="danger" onClick={() => setDialog("archive")}>Archive</Button>}
          </>
        )}
      </PageHead>
      <div className="stack">
        {s.archived && <p className="warn-box">This simulation is archived and cannot be run.</p>}
        <Facts items={[
          ["Technique", <Technique key="t" id={s.technique} name={s.technique_name} />],
          ["Tactics", s.tactics.map((t) => words(t.replaceAll("-", " "))).join(", ")],
          ["Platform", words(s.platform)],
          ["Origin", s.origin === "builtin" ? "Built in" : "Custom"],
          ["Version", `${s.current_version}, ${s.digest.slice(0, 12)}`],
          s.lab_agent && ["Agent test", <code key="a">{s.lab_agent.test_id}</code>],
          s.references.length > 0 && ["References", <>{s.references.map((r) => <div key={r}><a href={r} target="_blank" rel="noreferrer">{r}</a></div>)}</>],
        ]} />
        <Panel title="Telemetry it must leave" flush>
          <Table label="Expected telemetry" head={["Expectation", "Feed", "At least", "The event must satisfy"]}>
            {s.expected_telemetry.map((t) => (
              <tr key={t.id}>
                <td className="prose">{t.description}<small>{t.id}{!t.required && ", optional"}</small></td>
                <td><code>{[t.category, t.service].filter(Boolean).join("/")}</code></td>
                <td className="num">{t.min_count}</td>
                <td><code className="wrap">{show(t.match)}</code></td>
              </tr>
            ))}
          </Table>
        </Panel>
        <Panel title="Detection that must follow" flush>
          <Table label="Expected detections" head={["Expectation", "By technique", "By rule", "Severity", "Within"]}>
            {s.expected_detections.map((d) => (
              <tr key={d.id}>
                <td className="prose">{d.description}<small>{d.id}</small></td>
                <td>{d.techniques.map((t) => <div key={t}><Technique id={t} /></div>)}</td>
                <td>{d.rules.length ? d.rules.map((r) => <div key={r}><code>{r}</code></div>) : "-"}</td>
                <td>{d.severity}</td>
                <td className="nowrap">{seconds(d.max_latency_seconds)}</td>
              </tr>
            ))}
          </Table>
        </Panel>
        <details className="panel"><summary>Definition source</summary><Code>{s.source}</Code></details>
        <details className="panel">
          <summary>Versions ({s.versions.length})</summary>
          <Table label="Versions" head={["Version", "Digest", "Created", "By"]}>
            {s.versions.map((v) => <tr key={v.number}><td>{v.number}</td><td><code>{v.digest.slice(0, 16)}</code></td><td><Time value={v.created_at} /></td><td>{v.created_by}</td></tr>)}
          </Table>
        </details>
      </div>
      {dialog === "synthetic" && <SyntheticDialog s={s} onClose={close} />}
      {dialog === "manual" && <ManualDialog s={s} onClose={close} />}
      {dialog === "agent" && <AgentDialog s={s} onClose={close} />}
      {dialog === "archive" && (
        <Confirm title="Archive this simulation?" action="Archive" danger busy={archive.busy} error={archive.error} onConfirm={() => void archive.run()} onClose={close}>
          It disappears from the library. Runs and reports that used it stay. Saving the same id again brings it back.
        </Confirm>
      )}
    </>
  );
}

function SyntheticDialog({ s, onClose }: { s: SimulationDetail; onClose: () => void }) {
  const navigate = useNavigate();
  const [seed, setSeed] = useState("1");
  const [host, setHost] = useState("");
  const [faults, setFaults] = useState(NO_FAULTS);
  const start = useSyntheticRun((id) => navigate(`/runs/${id}`));
  const feeds = [...new Set(s.expected_telemetry.flatMap((t) => [t.category, t.service]).filter((f): f is string => Boolean(f)))];
  return (
    <Dialog title="Run synthetically" onClose={onClose}>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); void start.run(s.id, host.trim(), Number(seed), faults); }}>
        <p>Nothing is executed. The platform generates the telemetry of this behaviour and lets the enabled rules raise alerts.</p>
        <div className="row">
          <Input label="Seed" type="number" min={0} max={2147483647} required value={seed} onChange={setSeed} />
          <Input label="Host name" value={host} onChange={setHost} pattern="[A-Za-z0-9.\-]*" maxLength={253} placeholder="Default lab host" />
        </div>
        <details><summary>Inject faults</summary><Faults value={faults} onChange={setFaults} feeds={feeds} /></details>
        <ErrorBox error={start.error} />
        <div className="actions end"><Button onClick={onClose}>Cancel</Button><Button look="primary" type="submit" busy={start.busy}>Run</Button></div>
      </form>
    </Dialog>
  );
}

function ManualDialog({ s, onClose }: { s: SimulationDetail; onClose: () => void }) {
  const navigate = useNavigate();
  const targets = useApi<Target[]>("/targets");
  const [target, setTarget] = useState("");
  const [past, setPast] = useState(false);
  const [from, setFrom] = useState(() => isoToLocal(new Date(Date.now() - 600_000)));
  const [to, setTo] = useState(() => isoToLocal(new Date()));
  const start = useAction(async (id: string) => {
    const window = past ? { started_at: localToIso(from), ended_at: localToIso(to) } : {};
    const run = await post<{ id: string }>("/runs/external", { simulation_id: s.id, target_id: id, ...window });
    navigate(`/runs/${run.id}`);
  });
  return (
    <Dialog title="Record a manual run" onClose={onClose}>
      <Load from={targets}>
        {(all) => {
          const usable = all.filter((t) => t.active && t.platform === s.platform);
          const id = target || usable[0]?.id || "";
          if (!usable.length) return <Empty title={`No active ${words(s.platform)} lab host`}>An administrator registers hosts under Lab and agents.</Empty>;
          return (
            <form className="stack" onSubmit={(e) => { e.preventDefault(); void start.run(id); }}>
              <p>You perform the behaviour on the lab host. The platform records the time window and gives you a marker, then judges the telemetry you send.</p>
              <Select label="Lab host" value={id} onChange={setTarget} options={usable.map((t) => [t.id, t.hostname])} />
              <fieldset className="group">
                <legend>When</legend>
                <label className="check"><input type="radio" name="when" checked={!past} onChange={() => setPast(false)} /><span>Start now, finish later</span></label>
                <label className="check"><input type="radio" name="when" checked={past} onChange={() => setPast(true)} /><span>It already happened</span></label>
                {past && (
                  <div className="row">
                    <Input label="From (local time)" type="datetime-local" required value={from} onChange={setFrom} />
                    <Input label="To (local time)" type="datetime-local" required value={to} onChange={setTo} />
                  </div>
                )}
              </fieldset>
              <ErrorBox error={start.error} />
              <div className="actions end"><Button onClick={onClose}>Cancel</Button><Button look="primary" type="submit" busy={start.busy}>{past ? "Record run" : "Start run"}</Button></div>
            </form>
          );
        }}
      </Load>
    </Dialog>
  );
}

function AgentDialog({ s, onClose }: { s: SimulationDetail; onClose: () => void }) {
  const navigate = useNavigate();
  const agents = useApi<Agent[]>("/agents");
  const { user } = useApp();
  const permits = useApi<Authorization[]>("/authorizations");
  const [agent, setAgent] = useState("");
  const [mode, setMode] = useState("dry_run");
  const [permit, setPermit] = useState("");
  const start = useAction(async (agentId: string, permitId: string) => {
    const run = await post<{ id: string }>("/runs/agent", {
      simulation_id: s.id, agent_id: agentId, mode, authorization_id: mode === "execute" ? permitId : null,
    });
    navigate(`/runs/${run.id}`);
  });
  return (
    <Dialog title="Run on an agent" onClose={onClose}>
      <Load from={agents}>
        {(all) => {
          const usable = all.filter((a) => !a.revoked_at && a.target.active && a.target.platform === s.platform);
          const chosen = usable.find((a) => a.id === agent) ?? usable[0];
          if (!chosen) return <Empty title={`No active agent on a ${words(s.platform)} lab host`}>An administrator registers agents under Lab and agents.</Empty>;
          const now = Date.now();
          const fitting = (permits.data ?? []).filter((p) => p.issued_by !== user.username && !p.revoked_at && Date.parse(p.not_before) <= now && now < Date.parse(p.expires_at)
            && p.targets.includes(chosen.target.hostname) && p.techniques.some((t) => s.technique === t || s.technique.startsWith(`${t}.`)));
          const permitId = fitting.find((p) => p.id === permit)?.id ?? fitting[0]?.id ?? "";
          return (
            <form className="stack" onSubmit={(e) => { e.preventDefault(); void start.run(chosen.id, permitId); }}>
              <p>The server only names the test <code>{s.lab_agent?.test_id}</code> and its digest. The agent decides with its own allow-list, scope and execute switch.</p>
              <Select label="Agent" value={chosen.id} onChange={setAgent} options={usable.map((a) => [a.id, `${a.name} on ${a.target.hostname}`])} />
              <fieldset className="group">
                <legend>Mode</legend>
                <label className="check"><input type="radio" name="mode" checked={mode === "dry_run"} onChange={() => setMode("dry_run")} /><span>Dry run<small>Checks the whole path and reports what would be run.</small></span></label>
                <label className="check"><input type="radio" name="mode" checked={mode === "execute"} onChange={() => setMode("execute")} /><span>Execute<small>Needs a signed authorisation for this host and technique.</small></span></label>
              </fieldset>
              {mode === "execute" && <ErrorBox error={permits.error} retry={permits.reload} />}
              {mode === "execute" && permits.data && (fitting.length
                ? <Select label="Authorisation" value={permitId} onChange={setPermit} options={fitting.map((p) => [p.id, `${p.statement.slice(0, 70)} (${p.issued_by})`])} />
                : <p className="warn-box">No valid authorisation covers {s.technique} on {chosen.target.hostname}. A different administrator must approve execution under Lab and agents.</p>)}
              {mode === "execute" && !chosen.execute_enabled && <p className="warn-box">This agent last reported that execution is switched off on its host. It will answer with a dry run.</p>}
              <ErrorBox error={start.error} />
              <div className="actions end"><Button onClick={onClose}>Cancel</Button><Button look="primary" type="submit" busy={start.busy} disabled={mode === "execute" && !permitId}>Queue job</Button></div>
            </form>
          );
        }}
      </Load>
    </Dialog>
  );
}
