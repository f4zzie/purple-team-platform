import { useState } from "react";
import { post } from "../api";
import { useAction, useApp, useTitle } from "../hooks";
import { Button, ErrorBox, Input, PageHead, Panel } from "../ui";

export function Account() {
  useTitle("Account");
  const { user, notify } = useApp();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const differs = repeat !== "" && next !== repeat;
  const save = useAction(async () => {
    await post("/auth/password", { current, new: next });
    setCurrent(""); setNext(""); setRepeat("");
    notify("Password changed. Your other sessions ended.");
  });
  return (
    <>
      <PageHead title="Account" lead={`Signed in as ${user.username}, role ${user.role}.`} />
      <Panel title="Change password">
        <form className="stack narrow" onSubmit={(e) => { e.preventDefault(); if (!differs) void save.run(); }}>
          <Input label="Current password" type="password" value={current} onChange={setCurrent} required autoComplete="current-password" />
          <Input label="New password" type="password" value={next} onChange={setNext} required minLength={12} autoComplete="new-password" hint="At least 12 characters, without your user name." />
          <Input label="Repeat the new password" type="password" value={repeat} onChange={setRepeat} required autoComplete="new-password" aria-invalid={differs} hint={differs ? "The two passwords differ." : undefined} />
          <ErrorBox error={save.error} />
          <div className="actions"><Button look="primary" type="submit" busy={save.busy} disabled={differs}>Change password</Button></div>
        </form>
      </Panel>
    </>
  );
}
