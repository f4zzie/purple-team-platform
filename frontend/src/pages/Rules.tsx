import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { post } from "../api";
import { plural } from "../format";
import { useAction, useApi, useApp, useParam, useRole, useTitle } from "../hooks";
import type { Rule, RuleCheck } from "../types";
import { Button, Empty, ErrorBox, Facts, Input, Load, PageHead, Search, Select, Table, Tabs, Technique, TextArea, Time } from "../ui";
import { Bench } from "./Rule";

export const ORIGIN = { sigmahq: "SigmaHQ", import: "Imported", suggestion: "From a suggestion" } as const;

export function Rules() {
  useTitle("Rules");
  const [tab, setTab] = useParam("tab", "library");
  const analyst = useRole("analyst");
  return (
    <>
      <PageHead title="Rules" lead="Sigma rules with immutable versions. Only enabled rules raise synthetic alerts and count towards verdicts." />
      {analyst && <Tabs tabs={[["library", "Library"], ["import", "Import or write"]]} active={tab} onChange={setTab} />}
      {tab === "import" && analyst ? <Import /> : <Library />}
    </>
  );
}

function Library() {
  const analyst = useRole("analyst");
  const { notify } = useApp();
  const [q, setQ] = useParam("q");
  const [technique, setTechnique] = useParam("technique");
  const [enabled, setEnabled] = useParam("enabled");
  const [origin, setOrigin] = useParam("origin");
  const list = useApi<Rule[]>("/rules", { q, technique, enabled, origin });
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const bulk = useAction(async (on: boolean) => {
    const result = await post<{ changed: number }>("/rules/bulk", { ids: [...chosen], enabled: on });
    notify(`${plural(result.changed, "rule")} ${on ? "enabled" : "disabled"}`);
    setChosen(new Set());
    list.reload();
  });
  return (
    <div className="stack">
      <div className="filters">
        <Search label="Search" value={q} onChange={setQ} placeholder="Title or log source" />
        <Search label="Technique" value={technique} onChange={setTechnique} placeholder="T1059" />
        <Select label="State" value={enabled} onChange={setEnabled} options={[["", "Any"], ["true", "Enabled"], ["false", "Disabled"]]} />
        <Select label="Origin" value={origin} onChange={setOrigin} options={[["", "Any"], ...Object.entries(ORIGIN)]} />
        {analyst && <><Button disabled={!chosen.size} busy={bulk.busy} onClick={() => void bulk.run(true)}>Enable {chosen.size || ""}</Button><Button disabled={!chosen.size} busy={bulk.busy} onClick={() => void bulk.run(false)}>Disable {chosen.size || ""}</Button></>}
      </div>
      <ErrorBox error={bulk.error} />
      <Load from={list}>
        {(rows) => {
          const every = rows.length > 0 && rows.every((r) => chosen.has(r.id));
          return rows.length === 0 ? <Empty title="No rule fits these filters" /> : (
            <>
              <Table label="Rules" head={[
                ...(analyst ? [<input key="a" type="checkbox" aria-label="Select all shown" checked={every} onChange={() => setChosen(every ? new Set() : new Set(rows.map((r) => r.id)))} />] : []),
                "Rule", "State", "Level", "Techniques", "Log source", "Version", "Changed"]}>
                {rows.map((r) => (
                  <tr key={r.id}>
                    {analyst && <td><input type="checkbox" aria-label={`Select ${r.title}`} checked={chosen.has(r.id)} onChange={() => setChosen((old) => { const next = new Set(old); if (!next.delete(r.id)) next.add(r.id); return next; })} /></td>}
                    <td><Link to={`/rules/${r.id}`}>{r.title}</Link><small>{ORIGIN[r.origin]}</small></td>
                    <td><span className={r.enabled ? "state state-on" : "state"}>{r.enabled ? "Enabled" : "Disabled"}</span></td>
                    <td>{r.level}</td>
                    <td>{r.techniques.length ? r.techniques.map((t) => <div key={t}><Technique id={t} /></div>) : <span className="muted">none</span>}</td>
                    <td><code>{r.logsource}</code></td>
                    <td>{r.active_version}{r.latest_version > r.active_version && <small>{r.latest_version} is waiting</small>}</td>
                    <td className="nowrap"><Time value={r.updated_at} /></td>
                  </tr>
                ))}
              </Table>
              <p className="pager">{plural(rows.length, "rule")}, {rows.filter((r) => r.enabled).length} enabled</p>
            </>
          );
        }}
      </Load>
    </div>
  );
}

/** crypto.randomUUID exists only on https and localhost; this works on a plain lab address too. */
export function newId(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = ((b[6] ?? 0) & 0x0f) | 0x40;
  b[8] = ((b[8] ?? 0) & 0x3f) | 0x80;
  const hex = [...b].map((n) => n.toString(16).padStart(2, "0")).join("");
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
}

const template = () => `title: Describe what the rule finds
id: ${newId()}
status: experimental
description: One sentence.
author: You
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        OriginalFileName: PowerShell.EXE
        CommandLine|contains: ' -EncodedCommand '
    condition: selection
falsepositives:
    - Management software
level: medium
`;

function Import() {
  const navigate = useNavigate();
  const { notify } = useApp();
  const [source, setSource] = useState(template);
  const [note, setNote] = useState("");
  const [checked, setChecked] = useState<RuleCheck>();
  const change = (text: string) => { setSource(text); setChecked(undefined); check.clear(); save.clear(); };
  const check = useAction(async () => { setChecked(undefined); setChecked(await post<RuleCheck>("/rules/validate", { source })); });
  const save = useAction(async () => {
    const row = await post<Rule & { version: number }>("/rules", { source, note });
    notify(row.version === 1 ? "Imported. The rule is disabled." : `Stored as version ${row.version}. The active version is unchanged.`);
    navigate(`/rules/${row.id}`);
  });
  const load = async (file: File | undefined) => { if (file) change(await file.text()); };
  return (
    <div className="stack">
      <p className="prose">A rule must be valid Sigma and use only constructs this platform can evaluate. Anything else is refused with the reason, never treated as "no match". A known id adds a version.</p>
      <label className="btn plain file">Open a file<input type="file" accept=".yml,.yaml" onChange={(e) => void load(e.target.files?.[0])} /></label>
      <TextArea label="Rule (YAML)" value={source} onChange={change} rows={24} />
      <Input label="Note for this version" value={note} onChange={setNote} maxLength={2000} />
      <ErrorBox error={check.error ?? save.error} />
      {checked && (
        <div className="ok-box" role="status">
          <strong>Valid and supported</strong>
          <Facts items={[["Title", checked.title], ["Log source", <code key="l">{checked.logsource}</code>], ["Condition", <code key="c">{checked.condition_texts.join("; ")}</code>], ["Fields", checked.field_names.join(", ") || "keywords only"], ["Techniques", checked.techniques.join(", ") || "none"]]} />
          {checked.warnings.length > 0 && <ul>{checked.warnings.map((w) => <li key={w}>{w}</li>)}</ul>}
        </div>
      )}
      <div className="actions"><Button busy={check.busy} onClick={() => void check.run()}>Validate</Button><Button look="primary" busy={save.busy} onClick={() => void save.run()}>Import</Button></div>
      <Bench source={source} />
    </div>
  );
}
