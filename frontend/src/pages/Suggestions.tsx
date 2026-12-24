import { useState } from "react";
import { Link } from "react-router-dom";
import { post } from "../api";
import { plural, time, words } from "../format";
import { useAction, useApi, useApp, useParam, useRole, useTitle } from "../hooks";
import type { Accepted, Page, Suggestion, SuggestionKind, SuggestionListItem } from "../types";
import { Button, Code, Dialog, Empty, ErrorBox, Input, Load, PageHead, Pager, Select, Technique, TextArea } from "../ui";
import { EventDialog } from "./shared";

export const KINDS: Record<SuggestionKind, string> = {
  enable_source: "Collect a missing source",
  check_filter: "Check a collection filter",
  enable_rule: "Enable an existing rule",
  revise_rule: "Revise a rule",
  new_rule: "Add a rule",
  fix_alerting: "Repair alerting",
  reduce_latency: "Shorten the delay",
};

const LIMIT = 20;

export function Suggestions() {
  useTitle("Suggestions");
  const [status, setStatus] = useParam("status", "open");
  const [kind, setKind] = useParam("kind");
  const [offset, setOffset] = useParam("offset", "0");
  const [event, setEvent] = useState("");
  const list = useApi<Page<SuggestionListItem>>("/suggestions", { status: status === "all" ? "" : status, kind, limit: LIMIT, offset: Number(offset) });
  return (
    <>
      <PageHead title="Suggestions" lead="Derived from verdicts and the events behind them. Accepting a rule creates a disabled draft; nothing is deployed." />
      <div className="filters">
        <Select label="Status" value={status} onChange={setStatus} options={[["open", "Open"], ["accepted", "Accepted"], ["dismissed", "Dismissed"], ["all", "All"]]} />
        <Select label="Kind" value={kind} onChange={setKind} options={[["", "Any"], ...Object.entries(KINDS)]} />
      </div>
      <Load from={list}>
        {(page) => page.total === 0 ? <Empty title="No suggestion fits these filters" /> : (
          <div className="stack">
            {page.items.map((s) => (
              <SuggestionCard key={s.id} s={s} onChange={list.reload} onEvent={setEvent}
                source={<>from <Link to={`/runs/${s.run_id}`}>{s.simulation_name}</Link> ({s.data_origin === "synthetic" ? "synthetic data" : "lab data"})</>} />
            ))}
            <Pager total={page.total} limit={LIMIT} offset={Number(offset)} onChange={(o) => setOffset(String(o))} />
          </div>
        )}
      </Load>
      {event && <EventDialog id={event} onClose={() => setEvent("")} />}
    </>
  );
}

const RULE_KINDS: SuggestionKind[] = ["new_rule", "revise_rule"];

export function SuggestionCard({ s, onChange, onEvent, source }: {
  s: Suggestion; onChange: () => void; onEvent: (id: string) => void; source?: React.ReactNode;
}) {
  const analyst = useRole("analyst");
  const { notify } = useApp();
  const [dialog, setDialog] = useState<"" | "accept" | "dismiss">("");
  const v = s.validation;
  const isRule = RULE_KINDS.includes(s.kind);
  return (
    <article className="panel suggestion" aria-label={s.title}>
      <div className="panel-head">
        <div>
          <span className="kind">{KINDS[s.kind]}</span>
          <h3>{s.title}</h3>
          <small><Technique id={s.technique} /> {source}</small>
        </div>
        {s.status === "open" ? analyst && (
          <div className="actions">
            <Button onClick={() => setDialog("dismiss")}>Dismiss</Button>
            <Button look="primary" onClick={() => setDialog("accept")}>{isRule ? "Accept as draft" : "Accept"}</Button>
          </div>
        ) : <span className="muted">{words(s.status)} by {s.decided_by}, {time(s.decided_at)}</span>}
      </div>
      <p className="prose">{s.rationale}</p>
      {v.status !== "not_applicable" && (
        <div className={v.status === "validated_offline" ? "ok-box" : "warn-box"}>
          <strong>{v.status === "validated_offline" ? "Validated offline" : "Needs review"}</strong>: {plural(v.run_hits, "hit")} on this run's evidence,
          {" "}{plural(v.baseline_hits, "hit")} in {plural(v.baseline_events, "comparable benign event")}.
          {v.baseline_examples.length > 0 && <div>Benign matches: {v.baseline_examples.map((e) => <code key={e}>{e}</code>)}</div>}
          {v.notes.length > 0 && <ul>{v.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
        </div>
      )}
      {s.content && (s.content_kind === "text" ? <pre className="plain-text">{s.content}</pre> : <Code label={s.title}>{s.content}</Code>)}
      <div className="card-foot">
        {s.event_ids.length > 0 && <span>Built on: {s.event_ids.slice(0, 5).map((id, i) => <Button key={id} look="quiet" onClick={() => onEvent(id)}>event {i + 1}</Button>)}{s.event_ids.length > 5 && ` and ${s.event_ids.length - 5} more`}</span>}
        {s.rule_id && <Link to={`/rules/${s.rule_id}`}>{s.kind === "enable_rule" ? "Open the rule to enable it" : `Open rule, version ${s.rule_version}`}</Link>}
        {s.decision_note && <span>Note: {s.decision_note}</span>}
      </div>
      {dialog && <Decide s={s} accept={dialog === "accept"} onClose={() => setDialog("")} onDone={(text) => { setDialog(""); notify(text); onChange(); }} />}
    </article>
  );
}

function Decide({ s, accept, onClose, onDone }: { s: Suggestion; accept: boolean; onClose: () => void; onDone: (text: string) => void }) {
  const editable = accept && RULE_KINDS.includes(s.kind);
  const [content, setContent] = useState(s.content);
  const [note, setNote] = useState("");
  const decide = useAction(async () => {
    if (!accept) {
      await post(`/suggestions/${s.id}/dismiss`, { note });
      onDone("Dismissed");
      return;
    }
    const answer = await post<Accepted>(`/suggestions/${s.id}/accept`, editable && content !== s.content ? { note, content } : { note });
    onDone(!answer.rule ? "Accepted" : s.kind === "revise_rule" ? "Saved as a new version. Activate it on the rule's page."
      : s.kind === "new_rule" ? "Saved as a disabled rule. Enable it on the rule's page." : "Accepted. Enable the rule on its page.");
  });
  return (
    <Dialog title={accept ? "Accept suggestion" : "Dismiss suggestion"} onClose={onClose} wide={editable}>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); void decide.run(); }}>
        <p>{!accept ? "It stays on record with your note." : s.kind === "new_rule" ? "The rule is stored as a disabled draft. You decide on its page when it counts."
          : s.kind === "revise_rule" ? "The draft becomes a new version of the rule. The active version does not change until you activate it."
          : s.kind === "enable_rule" ? "This records your decision. Enable the rule on its page." : "This records that you will act on it. The platform changes nothing on your hosts or in your SIEM."}</p>
        {editable && <TextArea label="Rule" value={content} onChange={setContent} rows={20} />}
        <Input label="Note" value={note} onChange={setNote} maxLength={2000} />
        <ErrorBox error={decide.error} />
        <div className="actions end"><Button onClick={onClose}>Cancel</Button><Button look="primary" type="submit" busy={decide.busy}>{!accept ? "Dismiss" : editable ? "Save draft" : "Accept"}</Button></div>
      </form>
    </Dialog>
  );
}
