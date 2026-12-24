import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { get, post } from "../api";
import { plural, words } from "../format";
import { useAction, useApi, useApp, useParam, useRole, useTitle } from "../hooks";
import type { Atomic, Page, Simulation } from "../types";
import { Button, Dialog, Empty, ErrorBox, Input, Load, PageHead, Pager, Search, Select, Table, Tabs, Technique, TextArea } from "../ui";
import { Verdict } from "../verdict";
import { NO_FAULTS } from "./shared";

export function Simulations() {
  useTitle("Simulations");
  const [tab, setTab] = useParam("tab", "library");
  const [draft, setDraft] = useState("");
  const analyst = useRole("analyst");
  const tabs = [["library", "Library"], ["atomics", "Atomic Red Team"], ...(analyst ? [["custom", "Write a definition"] as const] : [])] as const;
  return (
    <>
      <PageHead title="Simulations" lead="Each simulation declares the telemetry a behaviour must leave and the detection that must follow." />
      <Tabs tabs={tabs} active={tab} onChange={setTab} />
      {tab === "library" && <Library />}
      {tab === "atomics" && <Atomics onTemplate={(source) => { setDraft(source); setTab("custom"); }} />}
      {tab === "custom" && analyst && <Editor initial={draft} />}
    </>
  );
}

function Library() {
  const { origin } = useApp();
  const analyst = useRole("analyst");
  const list = useApi<Simulation[]>("/simulations", { origin });
  const [text, setText] = useParam("q");
  const [platform, setPlatform] = useParam("platform");
  const [tactic, setTactic] = useParam("tactic");
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState(false);
  const tactics = useMemo(() => [...new Set((list.data ?? []).flatMap((s) => s.tactics))].sort(), [list.data]);
  const toggle = (id: string) =>
    setChosen((old) => { const next = new Set(old); if (!next.delete(id)) next.add(id); return next; });
  return (
    <Load from={list}>
      {(all) => {
        const needle = text.toLowerCase();
        const rows = all.filter((s) =>
          (!needle || `${s.name} ${s.id} ${s.technique} ${s.technique_name}`.toLowerCase().includes(needle)) &&
          (!platform || s.platform === platform) && (!tactic || s.tactics.includes(tactic)));
        const usable = rows.filter((s) => s.synthetic);
        const every = usable.length > 0 && usable.every((s) => chosen.has(s.id));
        return (
          <div className="stack">
            <div className="filters">
              <Search label="Search" value={text} onChange={setText} placeholder="Name or technique" />
              <Select label="Platform" value={platform} onChange={setPlatform} options={[["", "Any"], ["windows", "Windows"], ["linux", "Linux"], ["macos", "macOS"]]} />
              <Select label="Tactic" value={tactic} onChange={setTactic} options={[["", "Any"], ...tactics.map((t) => [t, words(t.replaceAll("-", " "))] as const)]} />
              {analyst && (
                <Button look="primary" disabled={chosen.size === 0} onClick={() => setOpen(true)}>
                  {chosen.size === 0 ? "Select simulations to run a campaign" : `Run ${chosen.size} as a campaign`}
                </Button>
              )}
            </div>
            {rows.length === 0 ? <Empty title="No simulation fits these filters" /> : (
              <Table label="Simulations" head={[
                ...(analyst ? [<input key="all" type="checkbox" aria-label="Select all shown" checked={every}
                  onChange={() => setChosen((old) => { const next = new Set(old); usable.forEach((s) => (every ? next.delete(s.id) : next.add(s.id))); return next; })} />] : []),
                "Simulation", "Technique", "Tactics", "Platform", `Latest ${origin} verdict`]}>
                {rows.map((s) => (
                  <tr key={s.id}>
                    {analyst && <td><input type="checkbox" aria-label={`Select ${s.name}`} checked={chosen.has(s.id)} disabled={!s.synthetic} title={s.synthetic ? undefined : "This definition has no synthetic steps"} onChange={() => toggle(s.id)} /></td>}
                    <td><Link to={`/simulations/${s.id}`}>{s.name}</Link><small>{s.id}{s.origin === "custom" && ", custom"}{s.lab_agent && ", agent test available"}</small></td>
                    <td><Technique id={s.technique} name={s.technique_name} /></td>
                    <td>{s.tactics.map((t) => words(t.replaceAll("-", " "))).join(", ")}</td>
                    <td>{words(s.platform)}</td>
                    <td>{s.latest?.length ? s.latest.map((v) => <div key={v.expectation_id}><Verdict name={v.verdict} to={`/runs/${v.run_id}`} /></div>) : <span className="muted">Never run</span>}</td>
                  </tr>
                ))}
              </Table>
            )}
            {open && <CampaignDialog ids={all.filter((s) => chosen.has(s.id)).map((s) => s.id)} onClose={() => setOpen(false)} />}
          </div>
        );
      }}
    </Load>
  );
}

function CampaignDialog({ ids, onClose }: { ids: string[]; onClose: () => void }) {
  const navigate = useNavigate();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [seed, setSeed] = useState("");
  const start = useAction(async () => {
    const created = await post<{ id: string }>("/campaigns", {
      name, description, seed: seed === "" ? null : Number(seed),
      items: ids.map((id) => ({ simulation_id: id, options: NO_FAULTS })),
    });
    navigate(`/campaigns/${created.id}`);
  });
  return (
    <Dialog title={`Run ${plural(ids.length, "simulation")}`} onClose={onClose}>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); void start.run(); }}>
        <p>The platform generates synthetic telemetry, and the synthetic SIEM raises alerts from the rules that are enabled now.</p>
        <Input label="Name" value={name} onChange={setName} required maxLength={300} autoFocus />
        <Input label="Description" value={description} onChange={setDescription} maxLength={2000} />
        <Input label="Seed" type="number" min={0} max={2147483647} value={seed} onChange={setSeed} hint="Optional. The same seed repeats the same behaviour." />
        <ErrorBox error={start.error} />
        <div className="actions end"><Button onClick={onClose}>Cancel</Button><Button look="primary" type="submit" busy={start.busy}>Run campaign</Button></div>
      </form>
    </Dialog>
  );
}

const TEMPLATE = `id: my-simulation
name: Name of the behaviour
description: What is done and why it matters.
technique: T1082
platform: windows
references: ["https://attack.mitre.org/techniques/T1082/"]
expected_telemetry:
  - id: process-start
    description: Process creation of the program
    category: process_creation
    match:
      program:
        OriginalFileName: sysinfo.exe
expected_detections:
  - id: alert
    description: An alert for this behaviour
    techniques: [T1082]
    severity: low
    max_latency_seconds: 300
synthetic:
  steps:
    - event: process
      image: C:\\Windows\\System32\\systeminfo.exe
      original_file_name: sysinfo.exe
      command_line: systeminfo /fo csv
`;

function Editor({ initial }: { initial: string }) {
  const navigate = useNavigate();
  const { notify } = useApp();
  const [source, setSource] = useState(initial || TEMPLATE);
  const [valid, setValid] = useState("");
  const check = useAction(async () => {
    setValid("");
    const found = await post<{ name: string; technique: string }>("/simulations/validate", { source });
    setValid(`Valid: ${found.name} (${found.technique})`);
  });
  const save = useAction(async () => {
    const row = await post<Simulation>("/simulations", { source });
    notify(`Saved '${row.name}' as version ${row.current_version}`);
    navigate(`/simulations/${row.id}`);
  });
  return (
    <div className="stack">
      <p className="prose">A definition states expectations. It has no place for a command, and the server could not send one. Saving an existing custom id adds a version.</p>
      <TextArea label="Definition (YAML)" value={source} rows={28} onChange={(v) => { setSource(v); setValid(""); check.clear(); save.clear(); }} />
      <ErrorBox error={check.error ?? save.error} />
      {valid && <p className="ok-box" role="status">{valid}</p>}
      <div className="actions"><Button busy={check.busy} onClick={() => void check.run()}>Validate</Button><Button look="primary" busy={save.busy} onClick={() => void save.run()}>Save</Button></div>
    </div>
  );
}

const LIMIT = 50;

function Atomics({ onTemplate }: { onTemplate: (source: string) => void }) {
  const [text, setText] = useParam("q");
  const [technique, setTechnique] = useParam("technique");
  const [platform, setPlatform] = useParam("platform");
  const [offset, setOffset] = useParam("offset", "0");
  const analyst = useRole("analyst");
  const admin = useRole("admin");
  const [importing, setImporting] = useState(false);
  const list = useApi<Page<Atomic>>("/atomics", { q: text, technique, platform, limit: LIMIT, offset: Number(offset) });
  const template = useAction(async (guid: string) => onTemplate((await get<{ source: string }>(`/atomics/${guid}/template`)).source));
  return (
    <div className="stack">
      <p className="prose">Descriptions from Atomic Red Team at a pinned commit. Commands are not imported: the platform keeps a digest and a link to the source. Perform a test yourself on a lab host, then upload its telemetry.</p>
      <div className="filters">
        <Search label="Search" value={text} onChange={setText} placeholder="Name or description" />
        <Search label="Technique" value={technique} onChange={setTechnique} placeholder="T1033" />
        <Select label="Platform" value={platform} onChange={setPlatform} options={[["", "Any"], ["windows", "Windows"], ["linux", "Linux"], ["macos", "macOS"]]} />
        {admin && <Button onClick={() => setImporting(true)}>Import a technique</Button>}
      </div>
      <ErrorBox error={template.error} />
      <Load from={list}>
        {(page) => page.total === 0 ? <Empty title="No test fits these filters" /> : (
          <>
            <Table label="Atomic Red Team tests" head={["Test", "Technique", "Platforms", "Needs", "Source", ...(analyst ? [""] : [])]}>
              {page.items.map((a) => (
                <tr key={a.guid}>
                  <td className="prose"><b>{a.name}</b><small>{a.description}</small></td>
                  <td><Technique id={a.technique} />{a.source_technique !== a.technique && <small>was {a.source_technique}</small>}</td>
                  <td>{a.platforms.join(", ")}</td>
                  <td>{a.executor}{a.elevation_required && <small>elevated rights</small>}</td>
                  <td><a href={a.source_url} target="_blank" rel="noreferrer">GitHub</a><small title={a.command_sha256}>{a.command_sha256.slice(0, 10)}</small></td>
                  {analyst && <td><Button busy={template.busy} onClick={() => void template.run(a.guid)}>Use as template</Button></td>}
                </tr>
              ))}
            </Table>
            <Pager total={page.total} limit={LIMIT} offset={Number(offset)} onChange={(o) => setOffset(String(o))} />
          </>
        )}
      </Load>
      {importing && <AtomicImport onClose={() => setImporting(false)} onDone={() => { setImporting(false); list.reload(); }} />}
    </div>
  );
}

function AtomicImport({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { notify } = useApp();
  const [technique, setTechnique] = useState("");
  const [source, setSource] = useState("");
  const run = useAction(async () => {
    const body = source.trim() ? { source } : { technique: technique.trim().toUpperCase() };
    const result = await post<{ added: number; updated: number }>("/atomics/import", body);
    notify(`${result.added} added, ${result.updated} updated`);
    onDone();
  });
  return (
    <Dialog title="Import from Atomic Red Team" onClose={onClose}>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); void run.run(); }}>
        <Input label="Technique" value={technique} onChange={setTechnique} placeholder="T1033" pattern="[Tt]\d{4}(\.\d{3})?" required={!source.trim()} disabled={Boolean(source.trim())} hint="Downloads one file of the pinned commit from GitHub." />
        <TextArea label="Or paste a T*.yaml file" value={source} onChange={setSource} rows={8} />
        <ErrorBox error={run.error} />
        <div className="actions end"><Button onClick={onClose}>Cancel</Button><Button look="primary" type="submit" busy={run.busy}>Import</Button></div>
      </form>
    </Dialog>
  );
}
