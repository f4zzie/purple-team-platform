import { useState } from "react";
import { patch, post } from "../api";
import { isoToLocal, localToIso, time, words } from "../format";
import { useAction, useApi, useApp, useParam, useRole, useTitle } from "../hooks";
import type { Agent, Authorization, Target, Token } from "../types";
import { Button, Check, Code, Confirm, Dialog, Empty, ErrorBox, Input, Load, PageHead, Panel, Select, Table, Tabs, TextArea, Time } from "../ui";

export function Lab() {
  useTitle("Lab and agents");
  const admin = useRole("admin");
  const [tab, setTab] = useParam("tab", "targets");
  return (
    <>
      <PageHead title="Lab and agents" lead="An execution needs a registered host, a signed authorisation, and the agent's own consent. The server can never send a command." />
      <Tabs tabs={[["targets", "Lab hosts"], ["authorizations", "Authorisations"], ["agents", "Agents"], ...(admin ? [["tokens", "Ingest tokens"]] as const : [])]} active={tab} onChange={setTab} />
      {tab === "targets" && <Targets />}
      {tab === "authorizations" && <Authorizations />}
      {tab === "agents" && <Agents />}
      {tab === "tokens" && admin && <Tokens />}
    </>
  );
}

function Targets() {
  const admin = useRole("admin");
  const { notify } = useApp();
  const list = useApi<Target[]>("/targets");
  const [open, setOpen] = useState(false);
  const toggle = useAction(async (t: Target) => {
    await patch(`/targets/${t.id}`, { active: !t.active });
    notify(`${t.hostname} ${t.active ? "deactivated" : "activated"}`);
    list.reload();
  });
  return (
    <Panel title="Lab hosts" flush aside={admin && <Button look="primary" onClick={() => setOpen(true)}>Register a host</Button>}>
      <ErrorBox error={toggle.error} />
      <Load from={list}>
        {(rows) => rows.length === 0 ? <Empty title="No host is registered">Manual and agent runs need one. Synthetic runs do not.</Empty> : (
          <Table label="Lab hosts" head={["Host", "Platform", "Description", "State", "Registered", ...(admin ? [""] : [])]}>
            {rows.map((t) => (
              <tr key={t.id}><td>{t.hostname}</td><td>{words(t.platform)}</td><td className="prose">{t.description || "-"}</td><td><span className={t.active ? "state state-on" : "state"}>{t.active ? "Active" : "Inactive"}</span></td>
                <td className="nowrap"><Time value={t.created_at} /><small>{t.created_by}</small></td>
                {admin && <td><Button busy={toggle.busy} onClick={() => void toggle.run(t)}>{t.active ? "Deactivate" : "Activate"}</Button></td>}</tr>
            ))}
          </Table>
        )}
      </Load>
      {open && <NewTarget onClose={() => setOpen(false)} onDone={() => { setOpen(false); list.reload(); }} />}
    </Panel>
  );
}

function NewTarget({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [hostname, setHostname] = useState("");
  const [platform, setPlatform] = useState("windows");
  const [description, setDescription] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const save = useAction(async () => { await post("/targets", { hostname, platform, description, lab_confirmed: confirmed }); onDone(); });
  return (
    <Dialog title="Register a lab host" onClose={onClose}>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); void save.run(); }}>
        <Input label="Host name" value={hostname} onChange={setHostname} required maxLength={253} autoFocus hint="One name, as the host reports it. No address, no pattern." />
        <Select label="Platform" value={platform} onChange={setPlatform} options={[["windows", "Windows"], ["linux", "Linux"], ["macos", "macOS"]]} />
        <Input label="Description" value={description} onChange={setDescription} maxLength={2000} />
        <Check label="This host belongs to an isolated lab, and I may test it" checked={confirmed} onChange={setConfirmed} />
        <ErrorBox error={save.error} />
        <div className="actions end"><Button onClick={onClose}>Cancel</Button><Button look="primary" type="submit" busy={save.busy} disabled={!confirmed}>Register</Button></div>
      </form>
    </Dialog>
  );
}

function permitState(a: Authorization): [string, string] {
  if (a.revoked_at) return ["Revoked", `by ${a.revoked_by}`];
  if (Date.now() >= Date.parse(a.expires_at)) return ["Expired", ""];
  if (Date.now() < Date.parse(a.not_before)) return ["Not yet valid", ""];
  return ["Valid", ""];
}

function Authorizations() {
  const admin = useRole("admin");
  const { notify } = useApp();
  const list = useApi<Authorization[]>("/authorizations");
  const [open, setOpen] = useState(false);
  const [target, setTarget] = useState<Authorization>();
  const revoke = useAction(async (id: string) => {
    await post(`/authorizations/${id}/revoke`);
    setTarget(undefined);
    notify("Authorisation revoked. Waiting jobs that depend on it are withheld.");
    list.reload();
  });
  return (
    <Panel title="Authorisations" flush aside={admin && <Button look="primary" onClick={() => setOpen(true)}>Issue an authorisation</Button>}>
      <Load from={list}>
        {(rows) => rows.length === 0 ? <Empty title="No authorisation was issued">Dry runs need none.</Empty> : (
          <Table label="Authorisations" head={["Statement", "Hosts", "Techniques", "Valid", "State", ...(admin ? [""] : [])]}>
            {rows.map((a) => {
              const [state, note] = permitState(a);
              return (
                <tr key={a.id}><td className="prose">{a.statement}<small>issued by {a.issued_by}</small></td><td>{a.targets.join(", ")}</td><td>{a.techniques.join(", ")}</td>
                  <td className="nowrap">{time(a.not_before)}<small>to {time(a.expires_at)}</small></td>
                  <td><span className={state === "Valid" ? "state state-on" : "state"}>{state}</span>{note && <small>{note}</small>}</td>
                  {admin && <td>{state !== "Revoked" && state !== "Expired" && <Button look="danger" onClick={() => setTarget(a)}>Revoke</Button>}</td>}</tr>
              );
            })}
          </Table>
        )}
      </Load>
      {open && <NewAuthorization onClose={() => setOpen(false)} onDone={() => { setOpen(false); list.reload(); }} />}
      {target && <Confirm title="Revoke this authorisation?" action="Revoke" danger busy={revoke.busy} error={revoke.error} onClose={() => setTarget(undefined)} onConfirm={() => void revoke.run(target.id)}>It cannot be made valid again. Jobs that an agent has already fetched are not affected.</Confirm>}
    </Panel>
  );
}

function NewAuthorization({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const targets = useApi<Target[]>("/targets");
  const [statement, setStatement] = useState("");
  const [chosen, setChosen] = useState<string[]>([]);
  const [techniques, setTechniques] = useState("");
  const [from, setFrom] = useState(() => isoToLocal(new Date()));
  const [to, setTo] = useState(() => isoToLocal(new Date(Date.now() + 8 * 3_600_000)));
  const save = useAction(async () => {
    await post("/authorizations", {
      statement, target_ids: chosen, techniques: techniques.split(/[\s,]+/).filter(Boolean),
      not_before: localToIso(from), expires_at: localToIso(to),
    });
    onDone();
  });
  return (
    <Dialog title="Issue an authorisation" onClose={onClose}>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); void save.run(); }}>
        <TextArea label="Statement" value={statement} onChange={setStatement} rows={3} code={false} required hint="Who approved what, and where it is recorded. At least 10 characters." />
        <fieldset className="group"><legend>Hosts</legend>
          <Load from={targets}>{(all) => {
            const active = all.filter((t) => t.active);
            return active.length ? <>{active.map((t) => <Check key={t.id} label={t.hostname} checked={chosen.includes(t.id)} onChange={(on) => setChosen(on ? [...chosen, t.id] : chosen.filter((i) => i !== t.id))} />)}</> : <p className="muted">Register a host first.</p>;
          }}</Load>
        </fieldset>
        <Input label="Techniques" value={techniques} onChange={setTechniques} required placeholder="T1033, T1082" hint="A technique includes its sub-techniques." />
        <div className="row"><Input label="From (local time)" type="datetime-local" value={from} onChange={setFrom} required /><Input label="Until (local time)" type="datetime-local" value={to} onChange={setTo} required hint="At most 31 days" /></div>
        <ErrorBox error={save.error} />
        <div className="actions end"><Button onClick={onClose}>Cancel</Button><Button look="primary" type="submit" busy={save.busy} disabled={!chosen.length}>Sign and issue</Button></div>
      </form>
    </Dialog>
  );
}

function Agents() {
  const admin = useRole("admin");
  const { notify } = useApp();
  const list = useApi<Agent[]>("/agents");
  const [open, setOpen] = useState(false);
  const [target, setTarget] = useState<Agent>();
  const revoke = useAction(async (id: string) => { await post(`/agents/${id}/revoke`); setTarget(undefined); notify("Agent revoked"); list.reload(); });
  return (
    <Panel title="Agents" flush aside={admin && <Button look="primary" onClick={() => setOpen(true)}>Register an agent</Button>}>
      <Load from={list}>
        {(rows) => rows.length === 0 ? <Empty title="No agent is registered">The agent is a small Go program in integrations/agent. It polls this server; nothing connects to the host.</Empty> : (
          <Table label="Agents" head={["Agent", "Host", "Last seen", "Execution", "Clock", "State", ...(admin ? [""] : [])]}>
            {rows.map((a) => (
              <tr key={a.id}><td>{a.name}<small>{a.version ? `version ${a.version}` : "never connected"}</small></td><td>{a.target.hostname}</td><td className="nowrap"><Time value={a.last_seen_at} /></td>
                <td>{a.last_seen_at === null ? "-" : a.execute_enabled ? "Switched on by its owner" : "Dry run only"}</td>
                <td>{a.clock_skew_seconds === null ? "-" : `${a.clock_skew_seconds > 0 ? "+" : ""}${a.clock_skew_seconds} s`}</td>
                <td><span className={a.revoked_at ? "state" : "state state-on"}>{a.revoked_at ? "Revoked" : "Registered"}</span></td>
                {admin && <td>{!a.revoked_at && <Button look="danger" onClick={() => setTarget(a)}>Revoke</Button>}</td>}</tr>
            ))}
          </Table>
        )}
      </Load>
      {open && <NewAgent onClose={() => { setOpen(false); list.reload(); }} />}
      {target && <Confirm title={`Revoke ${target.name}?`} action="Revoke" danger busy={revoke.busy} error={revoke.error} onClose={() => setTarget(undefined)} onConfirm={() => void revoke.run(target.id)}>Its token stops working at once. Register a new agent to connect the host again.</Confirm>}
    </Panel>
  );
}

function NewAgent({ onClose }: { onClose: () => void }) {
  const targets = useApi<Target[]>("/targets");
  const [name, setName] = useState("");
  const [target, setTarget] = useState("");
  const [made, setMade] = useState<Agent & { token: string; server_public_key: string }>();
  const save = useAction(async (id: string) => setMade(await post("/agents", { name, target_id: id })));
  if (made) {
    const config = JSON.stringify({
      server_url: window.location.origin, agent_id: made.id, token_file: "token", server_public_key: made.server_public_key,
      tests_dir: "tests", allowlist_file: "allowlist.json", state_file: "state.json", scope: { hostnames: [made.target.hostname] }, execute: false,
    }, null, 2);
    return (
      <Dialog title={`Agent ${made.name}`} onClose={onClose}>
        <div className="stack">
          <p className="warn-box"><strong>The token is shown once.</strong> Store it on the host in a file only the agent's user can read.</p>
          <h3>Token</h3><Code label="Agent token">{made.token}</Code>
          <h3>agent.json</h3><Code label="Agent configuration">{config}</Code>
          <p>The owner of the host decides which tests may run: <code>ptp-agent -digests tests</code> prints the entries for allowlist.json.</p>
          <div className="actions end"><Button look="primary" onClick={onClose}>I have stored the token</Button></div>
        </div>
      </Dialog>
    );
  }
  return (
    <Dialog title="Register an agent" onClose={onClose}>
      <Load from={targets}>
        {(all) => {
          const active = all.filter((t) => t.active);
          const id = target || active[0]?.id || "";
          return active.length === 0 ? <Empty title="Register a lab host first" /> : (
            <form className="stack" onSubmit={(e) => { e.preventDefault(); void save.run(id); }}>
              <Input label="Name" value={name} onChange={setName} required maxLength={100} autoFocus />
              <Select label="Lab host" value={id} onChange={setTarget} options={active.map((t) => [t.id, t.hostname])} hint="The token works on this host only." />
              <ErrorBox error={save.error} />
              <div className="actions end"><Button onClick={onClose}>Cancel</Button><Button look="primary" type="submit" busy={save.busy}>Register</Button></div>
            </form>
          );
        }}
      </Load>
    </Dialog>
  );
}

function Tokens() {
  const { notify } = useApp();
  const list = useApi<Token[]>("/ingest-tokens");
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [made, setMade] = useState<Token & { token: string }>();
  const [target, setTarget] = useState<Token>();
  const save = useAction(async () => { setMade(await post("/ingest-tokens", { name })); list.reload(); });
  const revoke = useAction(async (id: string) => { await post(`/ingest-tokens/${id}/revoke`); setTarget(undefined); notify("Token revoked"); list.reload(); });
  const close = () => { setOpen(false); setMade(undefined); setName(""); };
  return (
    <Panel title="Ingest tokens" flush aside={<Button look="primary" onClick={() => setOpen(true)}>Create a token</Button>}>
      <Load from={list}>
        {(rows) => rows.length === 0 ? <Empty title="No token exists">A token lets a log shipper push telemetry. It opens nothing else.</Empty> : (
          <Table label="Ingest tokens" head={["Name", "Created", "Last used", "State", ""]}>
            {rows.map((t) => (
              <tr key={t.id}><td>{t.name}</td><td className="nowrap"><Time value={t.created_at} /><small>{t.created_by}</small></td><td className="nowrap"><Time value={t.last_used_at} /></td>
                <td><span className={t.revoked_at ? "state" : "state state-on"}>{t.revoked_at ? "Revoked" : "Valid"}</span></td>
                <td>{!t.revoked_at && <Button look="danger" onClick={() => setTarget(t)}>Revoke</Button>}</td></tr>
            ))}
          </Table>
        )}
      </Load>
      {open && (
        <Dialog title={made ? "Token created" : "Create an ingest token"} onClose={close}>
          {made ? (
            <div className="stack">
              <p className="warn-box"><strong>The token is shown once.</strong></p>
              <Code label="Ingest token">{made.token}</Code>
              <Code label="Example">{`curl --data-binary @events.jsonl \\\n  -H "Authorization: Bearer $TOKEN" \\\n  ${window.location.origin}/api/v1/telemetry/ingest`}</Code>
              <div className="actions end"><Button look="primary" onClick={close}>I have stored the token</Button></div>
            </div>
          ) : (
            <form className="stack" onSubmit={(e) => { e.preventDefault(); void save.run(); }}>
              <Input label="Name" value={name} onChange={setName} required maxLength={100} autoFocus hint="For example the host or shipper that uses it." />
              <ErrorBox error={save.error} />
              <div className="actions end"><Button onClick={close}>Cancel</Button><Button look="primary" type="submit" busy={save.busy}>Create</Button></div>
            </form>
          )}
        </Dialog>
      )}
      {target && <Confirm title={`Revoke '${target.name}'?`} action="Revoke" danger busy={revoke.busy} error={revoke.error} onClose={() => setTarget(undefined)} onConfirm={() => void revoke.run(target.id)}>Whatever uses this token can no longer deliver telemetry.</Confirm>}
    </Panel>
  );
}
