import { useState } from "react";
import { patch, post } from "../api";
import { useAction, useApi, useApp, useTitle } from "../hooks";
import type { Account, Role } from "../types";
import { Button, Dialog, ErrorBox, Input, Load, PageHead, Select, Table, Time } from "../ui";

const ROLES = [["viewer", "Viewer: reads everything except users and audit"], ["analyst", "Analyst: runs, rules, suggestions, telemetry"], ["admin", "Admin: also lab, agents, users, audit"]] as const;

export function Users() {
  useTitle("Users");
  const { user: me, notify } = useApp();
  const list = useApi<Account[]>("/users");
  const [open, setOpen] = useState(false);
  const [reset, setReset] = useState<Account>();
  const change = useAction(async (u: Account, body: { role?: Role; active?: boolean }) => {
    await patch(`/users/${u.id}`, body);
    notify(`${u.username} updated. Its sessions ended.`);
    list.reload();
  });
  const done = (text: string) => { setOpen(false); setReset(undefined); notify(text); list.reload(); };
  return (
    <>
      <PageHead title="Users" lead="A change of role, state or password ends the user's sessions."><Button look="primary" onClick={() => setOpen(true)}>Add a user</Button></PageHead>
      <ErrorBox error={change.error} />
      <Load from={list}>
        {(rows) => (
          <Table label="Users" head={["User", "Role", "State", "Last sign-in", "Created", ""]}>
            {rows.map((u) => (
              <tr key={u.id}><td>{u.username}{u.id === me.id && <small>you</small>}</td>
                <td><select aria-label={`Role of ${u.username}`} value={u.role} disabled={change.busy || u.id === me.id} onChange={(e) => void change.run(u, { role: e.target.value as Role })}>{ROLES.map(([r]) => <option key={r}>{r}</option>)}</select></td>
                <td><span className={u.active ? "state state-on" : "state"}>{u.active ? "Active" : "Inactive"}</span></td>
                <td className="nowrap"><Time value={u.last_login_at} /></td><td className="nowrap"><Time value={u.created_at} /></td>
                <td className="nowrap">{u.id !== me.id && <><Button onClick={() => setReset(u)}>Set password</Button> <Button look={u.active ? "danger" : "plain"} busy={change.busy} onClick={() => void change.run(u, { active: !u.active })}>{u.active ? "Deactivate" : "Activate"}</Button></>}</td></tr>
            ))}
          </Table>
        )}
      </Load>
      {open && <NewUser onClose={() => setOpen(false)} onDone={done} />}
      {reset && <SetPassword u={reset} onClose={() => setReset(undefined)} onDone={done} />}
    </>
  );
}

function NewUser({ onClose, onDone }: { onClose: () => void; onDone: (text: string) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("viewer");
  const save = useAction(async () => { await post("/users", { username, password, role }); onDone(`Added ${username.toLowerCase()}`); });
  return (
    <Dialog title="Add a user" onClose={onClose}>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); void save.run(); }}>
        <Input label="User name" value={username} onChange={setUsername} required maxLength={64} autoComplete="off" autoFocus />
        <Input label="Password" type="password" value={password} onChange={setPassword} required minLength={12} autoComplete="new-password" hint="At least 12 characters. The user can change it later." />
        <Select label="Role" value={role} onChange={setRole} options={ROLES} />
        <ErrorBox error={save.error} />
        <div className="actions end"><Button onClick={onClose}>Cancel</Button><Button look="primary" type="submit" busy={save.busy}>Add</Button></div>
      </form>
    </Dialog>
  );
}

function SetPassword({ u, onClose, onDone }: { u: Account; onClose: () => void; onDone: (text: string) => void }) {
  const [password, setPassword] = useState("");
  const save = useAction(async () => { await patch(`/users/${u.id}`, { password }); onDone(`Password of ${u.username} set`); });
  return (
    <Dialog title={`Set the password of ${u.username}`} onClose={onClose}>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); void save.run(); }}>
        <Input label="New password" type="password" value={password} onChange={setPassword} required minLength={12} autoComplete="new-password" autoFocus />
        <ErrorBox error={save.error} />
        <div className="actions end"><Button onClick={onClose}>Cancel</Button><Button look="primary" type="submit" busy={save.busy}>Set password</Button></div>
      </form>
    </Dialog>
  );
}
