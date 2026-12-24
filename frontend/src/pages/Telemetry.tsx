import { useState } from "react";
import { Link } from "react-router-dom";
import { finished, get, post } from "../api";
import { count, words } from "../format";
import { useAction, useApi, useApp, useParam, useRole, useTitle } from "../hooks";
import type { AlertRow, Batch, EventRow, Ingested, Job, Page, SourceRow } from "../types";
import { Button, Empty, ErrorBox, Facts, Input, Load, PageHead, Pager, Panel, Search, Select, Table, Tabs, TextArea, Time } from "../ui";
import { Verdict } from "../verdict";
import { EventDialog, OriginSwitch } from "./shared";

const LIMIT = 50;

export function Telemetry() {
  useTitle("Telemetry");
  const analyst = useRole("analyst");
  const [tab, setTab] = useParam("tab", analyst ? "sources" : "events");
  return (
    <>
      <PageHead title="Telemetry" lead="What arrived, from where, and when it was last seen."><OriginSwitch /></PageHead>
      {!analyst && <p>Lab telemetry and raw records require an analyst or administrator.</p>}
      <Tabs tabs={[...(analyst ? [["sources", "Sources"]] as const : []), ["events", "Events"], ["alerts", "Alerts"], ...(analyst ? [["batches", "Imports"], ["upload", "Upload"], ["wazuh", "Wazuh"]] as const : [])]} active={tab} onChange={setTab} />
      {tab === "sources" && analyst && <Sources />}
      {tab === "events" && <Events />}
      {tab === "alerts" && <Alerts />}
      {tab === "batches" && analyst && <Batches />}
      {tab === "upload" && analyst && <Upload />}
      {tab === "wazuh" && analyst && <Wazuh />}
    </>
  );
}

function Sources() {
  const { origin } = useApp();
  const list = useApi<SourceRow[]>("/telemetry/sources");
  return (
    <Load from={list}>
      {(all) => {
        const rows = all.filter((s) => s.data_origin === origin);
        return rows.length === 0 ? <Empty title={`No ${origin} telemetry yet`}>{origin === "lab" ? "Upload a file, push to the API with an ingest token, or fetch from Wazuh." : "Synthetic runs create it."}</Empty> : (
          <Table label="Sources" head={["Host", "Source", "Service", "Events", "First event", "Last event", "Last arrival"]}>
            {rows.map((s) => (
              <tr key={`${s.host}-${s.source}-${s.service}`}><td>{s.host}</td><td>{s.source}</td><td>{s.service ?? "-"}</td><td className="num">{count(s.events)}</td>
                <td className="nowrap"><Time value={s.first_event_at} /></td><td className="nowrap"><Time value={s.last_event_at} /></td><td className="nowrap"><Time value={s.last_ingest_at} /></td></tr>
            ))}
          </Table>
        );
      }}
    </Load>
  );
}

function Events() {
  const { origin } = useApp();
  const [host, setHost] = useParam("host");
  const [feed, setFeed] = useParam("feed");
  const [offset, setOffset] = useParam("offset", "0");
  const [open, setOpen] = useState("");
  const list = useApi<Page<EventRow>>("/events", { origin, host, feed, limit: LIMIT, offset: Number(offset) });
  return (
    <div className="stack">
      <div className="filters"><Search label="Host" value={host} onChange={setHost} /><Search label="Category or service" value={feed} onChange={setFeed} placeholder="process_creation" /></div>
      <Load from={list}>
        {(page) => page.total === 0 ? <Empty title="No event fits these filters" /> : (
          <>
            <Table label="Events" head={["Time", "Event", "Category", "Source", "Host"]}>
              {page.items.map((e) => (
                <tr key={e.id}><td className="nowrap"><Time value={e.timestamp} /></td>
                  <td><Button look="quiet" className="linklike mono" onClick={() => setOpen(e.id)}>{e.summary || e.id}</Button></td>
                  <td>{e.categories.join(", ") || "-"}</td><td>{e.source}</td><td>{e.host}</td></tr>
              ))}
            </Table>
            <Pager total={page.total} limit={LIMIT} offset={Number(offset)} onChange={(o) => setOffset(String(o))} />
          </>
        )}
      </Load>
      {open && <EventDialog id={open} onClose={() => setOpen("")} />}
    </div>
  );
}

function Alerts() {
  const { origin } = useApp();
  const [q, setQ] = useParam("q");
  const [host, setHost] = useParam("host");
  const [offset, setOffset] = useParam("offset", "0");
  const [open, setOpen] = useState("");
  const list = useApi<Page<AlertRow>>("/alerts", { origin, host, q, limit: LIMIT, offset: Number(offset) });
  return (
    <div className="stack">
      <div className="filters"><Search label="Rule" value={q} onChange={setQ} /><Search label="Host" value={host} onChange={setHost} /></div>
      <Load from={list}>
        {(page) => page.total === 0 ? <Empty title="No alert fits these filters" /> : (
          <>
            <Table label="Alerts" head={["Time", "Alert", "Severity", "Techniques", "Host", "Event"]}>
              {page.items.map((a) => {
                const event = a.event_ids[0];
                return (
                  <tr key={a.id}><td className="nowrap"><Time value={a.timestamp} /></td><td>{a.rule_name}<small>{a.rule_ref}</small></td><td>{a.severity}</td>
                    <td>{a.techniques.join(", ") || "none"}</td><td>{a.host}</td>
                    <td>{event ? <Button look="quiet" onClick={() => setOpen(event)}>Show</Button> : <span className="muted">not named</span>}</td></tr>
                );
              })}
            </Table>
            <Pager total={page.total} limit={LIMIT} offset={Number(offset)} onChange={(o) => setOffset(String(o))} />
          </>
        )}
      </Load>
      {open && <EventDialog id={open} onClose={() => setOpen("")} />}
    </div>
  );
}

function BatchFacts({ b }: { b: Batch }) {
  return (
    <>
      <Facts items={[["Records read", count(b.records)], ["New events", count(b.events)], ["New alerts", count(b.alerts)], ["Already known", count(b.duplicates)], ["Rejected", count(b.error_count)], ["Parser", b.parser]]} />
      {b.errors.length > 0 && <ul className="notes">{b.errors.slice(0, 10).map((e) => <li key={`${e.record}-${e.message}`}>Record {e.record}: {e.message}</li>)}{b.error_count > 10 && <li>and {b.error_count - 10} more</li>}</ul>}
    </>
  );
}

function Batches() {
  const [offset, setOffset] = useParam("offset", "0");
  const list = useApi<Page<Batch>>("/telemetry/batches", { limit: LIMIT, offset: Number(offset) });
  return (
    <Load from={list}>
      {(page) => page.total === 0 ? <Empty title="Nothing has been imported yet">Imports are always lab data. Synthetic runs are not listed here.</Empty> : (
        <>
          <Table label="Imports" head={["Time", "Channel", "Label", "Parser", "Events", "Alerts", "Known", "Rejected", "By"]}>
            {page.items.map((b) => (
              <tr key={b.id}><td className="nowrap"><Time value={b.at} /></td><td>{words(b.channel)}</td><td>{b.label || "-"}</td><td>{b.parser}</td>
                <td className="num">{b.events}</td><td className="num">{b.alerts}</td><td className="num">{b.duplicates}</td>
                <td className="num" title={b.errors.map((e) => `${e.record}: ${e.message}`).join("\n") || undefined}>{b.error_count}</td><td>{b.created_by}</td></tr>
            ))}
          </Table>
          <Pager total={page.total} limit={LIMIT} offset={Number(offset)} onChange={(o) => setOffset(String(o))} />
        </>
      )}
    </Load>
  );
}

function Upload() {
  const parsers = useApi<Record<string, string>>("/telemetry/parsers");
  const [content, setContent] = useState("");
  const [file, setFile] = useState<File>();
  const [parser, setParser] = useState("auto");
  const [mapping, setMapping] = useState('{\n  "timestamp": "time",\n  "host": "computer",\n  "product": "windows",\n  "category": "process_creation",\n  "fields": {"CommandLine": "cmd"}\n}');
  const [host, setHost] = useState("");
  const [label, setLabel] = useState("");
  const [result, setResult] = useState<Ingested>();
  const [job, setJob] = useState<Job | null>();
  const [problem, setProblem] = useState("");
  const send = useAction(async () => {
    setResult(undefined);
    setJob(undefined);
    setProblem("");
    let map: unknown = null;
    if (parser === "generic") {
      try { map = JSON.parse(mapping); } catch { setProblem("The mapping is not valid JSON."); return; }
    }
    const batch = await post<Ingested>("/telemetry/upload", { content: file ? await file.text() : content, parser, mapping: map, host: host || null, label: label || file?.name || "" });
    setResult(batch);
    setJob(await finished(batch.job));
  });
  return (
    <form className="stack" onSubmit={(e) => { e.preventDefault(); void send.run(); }}>
      <p className="prose">Uploaded telemetry is lab data. Runs on the same host and time are judged again right away.</p>
      <div className="filters">
        <Select label="Format" value={parser} onChange={setParser} options={Object.entries(parsers.data ?? { auto: "Detect" }).map(([k, v]) => [k, `${words(k)}: ${v}`])} />
        <Input label="Label" value={label} onChange={setLabel} maxLength={300} />
        {(parser === "auditd" || parser === "auto") && <Input label="Host" value={host} onChange={setHost} maxLength={253} placeholder="Audit lines without node=" />}
      </div>
      <ErrorBox error={parsers.error} retry={parsers.reload} />
      {parser === "generic" && <TextArea label="Field mapping (JSON)" value={mapping} onChange={setMapping} rows={8} />}
      <div className="actions">
        <label className="btn plain file">Choose a file<input type="file" onChange={(e) => setFile(e.target.files?.[0])} /></label>
        {file && <span>{file.name}, {count(file.size)} bytes <Button look="quiet" onClick={() => setFile(undefined)}>Remove</Button></span>}
      </div>
      {!file && <TextArea label="Or paste records" value={content} onChange={setContent} rows={10} />}
      {problem && <p className="error-box" role="alert">{problem}</p>}
      <ErrorBox error={send.error} />
      <div className="actions"><Button look="primary" type="submit" busy={send.busy} disabled={!file && !content.trim()}>Upload</Button></div>
      {result && (
        <Panel title="Result">
          <BatchFacts b={result} />
          {result.job === null ? <p className="muted">No finished lab run covers this host and time.</p>
            : !job?.result?.evaluated ? <p className="muted" role="status">{send.busy ? "The records are stored. Runs on this host and time are being judged again." : "The records are stored, but judging failed."}</p> : (
            <Table label="Runs judged again" head={["Run", "Before", "After"]}>
              {job.result.evaluated.map((e) => <tr key={e.run_id}><td><Link to={`/runs/${e.run_id}`}>{e.run_id.slice(0, 8)}</Link></td><td><Verdict name={e.before} /></td><td>{e.error ?? <Verdict name={e.after} />}</td></tr>)}
            </Table>
          )}
        </Panel>
      )}
    </form>
  );
}

interface WazuhStatus { configured: boolean; reachable: boolean; detail: string; cluster?: string; version?: string }

function Wazuh() {
  const status = useApi<WazuhStatus>("/wazuh/status");
  const [agents, setAgents] = useState<Record<string, string>[]>();
  const load = useAction(async () => setAgents(await get<Record<string, string>[]>("/wazuh/agents")));
  return (
    <Load from={status}>
      {(s) => (
        <div className="stack">
          <Panel title="Connection" aside={<Button onClick={status.reload}>Test again</Button>}>
            {!s.configured ? (
              <p className="prose">Wazuh is not configured. The address and the credentials are set in the server's environment (<code>PTP_WAZUH_INDEXER_URL</code>, <code>_USER</code>, <code>_PASSWORD</code>); the interface can neither read nor change them.</p>
            ) : s.reachable ? (
              <p className="ok-box">The indexer answers{s.cluster && `: cluster ${s.cluster}`}{s.version && `, version ${s.version}`}. Open a finished lab run to fetch its alerts and events.</p>
            ) : <p className="error-box" role="alert">The indexer does not answer: {s.detail}</p>}
          </Panel>
          {s.configured && (
            <Panel title="Wazuh agents" aside={<Button busy={load.busy} onClick={() => void load.run()}>List agents</Button>}>
              <ErrorBox error={load.error} />
              {agents && (agents.length ? (
                <Table label="Wazuh agents" head={["Id", "Name", "Address", "Status", "Last contact"]}>
                  {agents.map((a) => <tr key={a.id}><td>{a.id}</td><td>{a.name}</td><td>{a.ip}</td><td>{a.status}</td><td>{a.lastKeepAlive}</td></tr>)}
                </Table>
              ) : <Empty title="The manager knows no agent" />)}
            </Panel>
          )}
        </div>
      )}
    </Load>
  );
}
