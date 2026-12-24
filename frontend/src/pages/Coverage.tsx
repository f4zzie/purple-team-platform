import { useState } from "react";
import { Link } from "react-router-dom";
import { post } from "../api";
import { count, plural } from "../format";
import { useAction, useApi, useApp, useParam, useRole, useTitle } from "../hooks";
import type { Cell, MatrixData, Snapshot, SnapshotDiff, VerdictName } from "../types";
import { Button, Dialog, Empty, ErrorBox, Input, Load, PageHead, Panel, Search, Select, Table, Technique, Time } from "../ui";
import { COVERAGE, COVERAGE_ORDER, CoverageTag, Verdict } from "../verdict";
import { OriginSwitch } from "./shared";

const RANK = ["validated_failing", "telemetry_gap", "possibly_detected", "validated_prevented", "validated_detected", "rule_only", "no_rule"] as const;

/** A technique shows its own state or the most urgent state below it. */
function stateOf(cell: Cell & { children?: Cell[] }) {
  const states = [cell, ...(cell.children ?? [])].map((c) => c.coverage?.state ?? "no_rule");
  return RANK.find((s) => states.includes(s)) ?? "no_rule";
}

export function Coverage() {
  useTitle("ATT&CK coverage");
  const { origin } = useApp();
  const matrix = useApi<MatrixData>("/attack/matrix", { origin });
  const [technique, setTechnique] = useParam("technique");
  const [show, setShow] = useParam("show", "relevant");
  return (
    <>
      <PageHead title="ATT&CK coverage" lead="A rule alone is a claim. Only a run shows whether it holds.">
        <OriginSwitch />
        <a className="btn plain" href={`/api/v1/attack/navigator?origin=${origin}`}>Navigator layer</a>
      </PageHead>
      <Load from={matrix}>
        {(m) => {
          const cells = m.tactics.flatMap((t) => t.techniques);
          const chosen = cells.find((c) => c.id === technique.split(".")[0]);
          return (
            <div className="stack">
              <ul className="cov-legend">
                {COVERAGE_ORDER.map((s) => <li key={s} title={m.states[s].description}><CoverageTag state={s} /> <b>{count(m.summary[s])}</b></li>)}
              </ul>
              <div className="filters">
                <Select label="Show" value={show} onChange={setShow} options={[["relevant", "With a rule or a verdict"], ["all", "All techniques"]]} />
                <Search label="Technique" value={technique} onChange={setTechnique} placeholder="T1059" />
              </div>
              {technique && (chosen ? <Detail cell={chosen} only={technique} onClose={() => setTechnique("")} /> : <Empty title={`${technique} is not in ATT&CK ${m.version}`} />)}
              <Matrix m={m} all={show === "all"} active={technique} onSelect={setTechnique} />
              <Snapshots />
            </div>
          );
        }}
      </Load>
    </>
  );
}

function Matrix({ m, all, active, onSelect }: { m: MatrixData; all: boolean; active: string; onSelect: (id: string) => void }) {
  return (
    <div className="matrix" role="region" aria-label="ATT&CK matrix" tabIndex={0}>
      {m.tactics.map((t) => {
        const cells = t.techniques.map((c) => ({ c, state: stateOf(c) }));
        const shown = all ? cells : cells.filter((x) => x.state !== "no_rule");
        return (
          <section key={t.id}>
            <h3>{t.name}<small>{cells.filter((x) => x.state !== "no_rule").length} of {cells.length}</small></h3>
            {shown.length === 0 && <p className="muted">No rule, no verdict</p>}
            {shown.map(({ c, state }) => {
              const below = c.children.filter((s) => (s.coverage?.state ?? "no_rule") !== "no_rule").length;
              return (
                <button key={c.id} type="button" className={`cell cov-${state}`} aria-pressed={active.split(".")[0] === c.id}
                  aria-label={`${c.id} ${c.name}: ${COVERAGE[state].label}`} title={`${COVERAGE[state].label}${below ? `; ${plural(below, "sub-technique")} covered or tested` : ""}`}
                  onClick={() => { onSelect(c.id); window.scrollTo({ top: 0 }); }}>
                  <i aria-hidden="true">{COVERAGE[state].mark}</i>
                  <span>{c.name}<small>{c.id}</small></span>
                </button>
              );
            })}
          </section>
        );
      })}
    </div>
  );
}

function Detail({ cell, only, onClose }: { cell: Cell & { children: Cell[] }; only: string; onClose: () => void }) {
  const rows = [cell, ...cell.children].filter((c) => c.id === cell.id || c.id === only || (c.coverage && c.coverage.state !== "no_rule"));
  return (
    <Panel title={`${cell.id} ${cell.name}`} flush aside={<Button look="quiet" onClick={onClose}>Close</Button>}>
      <Table label="Coverage of the technique" head={["Technique", "State", "Rules enabled", "Latest verdicts", ""]}>
        {rows.map((c) => (
          <tr key={c.id} className={c.id === only ? "marked" : undefined}>
            <td><code>{c.id}</code> {c.name}</td>
            <td><CoverageTag state={c.coverage?.state ?? "no_rule"} /></td>
            <td>{c.coverage ? `${c.coverage.rules_enabled} of ${c.coverage.rules_total}` : "0"}</td>
            <td>{Object.entries(c.coverage?.verdicts ?? {}).map(([v, n]) => <div key={v}>{n} × <Verdict name={v as VerdictName} /></div>)}
              {!Object.keys(c.coverage?.verdicts ?? {}).length && <span className="muted">Not tested</span>}</td>
            <td className="nowrap"><Link to={`/rules?technique=${c.id}`}>Rules</Link> <Link to={`/detections?technique=${c.id}`}>Verdicts</Link></td>
          </tr>
        ))}
      </Table>
      {cell.children.length > 0 && <p className="pager">{plural(cell.children.length, "sub-technique")}; those without rule and verdict are left out.</p>}
    </Panel>
  );
}

function Snapshots() {
  const { origin, notify } = useApp();
  const analyst = useRole("analyst");
  const list = useApi<Snapshot[]>("/attack/snapshots");
  const [naming, setNaming] = useState(false);
  const [name, setName] = useState("");
  const [before, setBefore] = useState("");
  const [after, setAfter] = useState("");
  const diff = useApi<SnapshotDiff>(before && after && before !== after ? "/attack/snapshots/compare" : null, { before, after });
  const save = useAction(async () => {
    await post("/attack/snapshots", { name, origin });
    setNaming(false);
    setName("");
    notify("Snapshot saved");
    list.reload();
  });
  return (
    <Panel title="Snapshots" aside={analyst && <Button onClick={() => setNaming(true)}>Save a snapshot</Button>}>
      <Load from={list}>
        {(all) => {
          const own = all.filter((s) => s.origin === origin);
          if (!own.length) return <p className="muted">No snapshot of {origin} coverage yet. A snapshot lets you show progress later.</p>;
          const options = [["", "Choose"], ...own.map((s) => [s.id, `${s.name}, ${s.created_at.slice(0, 16).replace("T", " ")}`] as const)] as const;
          return (
            <div className="stack">
              <Table label="Snapshots" head={["Snapshot", "Created", ...COVERAGE_ORDER.slice(0, 4).map((s) => COVERAGE[s].label)]}>
                {own.map((s) => (
                  <tr key={s.id}><td>{s.name}<small>{s.created_by}, ATT&CK {s.attack_version}</small></td><td className="nowrap"><Time value={s.created_at} /></td>
                    {COVERAGE_ORDER.slice(0, 4).map((k) => <td key={k} className="num">{s.summary[k]}</td>)}</tr>
                ))}
              </Table>
              {own.length > 1 && (
                <div className="filters">
                  <Select label="Before" value={before} onChange={setBefore} options={options} />
                  <Select label="After" value={after} onChange={setAfter} options={options} />
                </div>
              )}
              {(diff.data || diff.error || diff.loading) && (
                <Load from={diff}>
                  {(d) => d.changes.length === 0 ? <Empty title="No technique changed its state" /> : (
                    <Table label="Changes between the snapshots" head={["Technique", "Before", "After"]}>
                      {d.changes.map((c) => <tr key={c.technique}><td><Technique id={c.technique} name={c.name} /></td><td><CoverageTag state={c.before} /></td><td><CoverageTag state={c.after} /></td></tr>)}
                    </Table>
                  )}
                </Load>
              )}
            </div>
          );
        }}
      </Load>
      {naming && (
        <Dialog title="Save a snapshot" onClose={() => setNaming(false)}>
          <form className="stack" onSubmit={(e) => { e.preventDefault(); void save.run(); }}>
            <Input label="Name" value={name} onChange={setName} required maxLength={300} autoFocus hint={`Keeps the state of all techniques for ${origin} data.`} />
            <ErrorBox error={save.error} />
            <div className="actions end"><Button onClick={() => setNaming(false)}>Cancel</Button><Button look="primary" type="submit" busy={save.busy}>Save</Button></div>
          </form>
        </Dialog>
      )}
    </Panel>
  );
}
