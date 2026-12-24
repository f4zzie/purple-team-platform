import { Link } from "react-router-dom";
import { Funnel, Trend, VerdictLegend } from "../charts";
import { count, percent, plural, seconds, time } from "../format";
import { useApi, useApp, useRole, useTitle } from "../hooks";
import type { Overview as Data, SuggestionKind } from "../types";
import { Empty, Load, PageHead, Panel, Stat, Table, Technique } from "../ui";
import { COVERAGE_ORDER, CoverageTag, Verdict } from "../verdict";
import { OriginSwitch } from "./shared";
import { KINDS } from "./Suggestions";

export function Overview() {
  useTitle("Overview");
  const { origin } = useApp();
  const data = useApi<Data>("/overview", { origin });
  return (
    <>
      <PageHead title="Overview" lead="The latest verdict of every expectation, and the link of the chain at which detections are lost.">
        <OriginSwitch />
      </PageHead>
      <Load from={data}>{(d) => (d.metrics.expectations === 0 && d.recent_runs.length === 0 ? <FirstSteps /> : <Content d={d} />)}</Load>
    </>
  );
}

function FirstSteps() {
  const { origin } = useApp();
  const analyst = useRole("analyst");
  if (origin === "lab") {
    return (
      <Empty title="No lab run yet">
        Register a host under <Link to="/lab">Lab and agents</Link>, perform a simulation there, and send its telemetry.
      </Empty>
    );
  }
  return (
    <Empty title="Nothing has been validated yet">
      {analyst ? (
        <>Enable the rules you use under <Link to="/rules">Rules</Link>, then select simulations and <Link to="/simulations">run a campaign</Link>. The command <code>ptp seed-demo</code> does both with example data.</>
      ) : (
        "An analyst has to run a campaign first."
      )}
    </Empty>
  );
}

function Content({ d }: { d: Data }) {
  const m = d.metrics;
  const { origin } = useApp();
  return (
    <div className="stack">
      <Panel title="Where detection breaks" aside={<span className="muted">{plural(m.expectations, "expectation")} with a result</span>}>
        <div className="hero">
          <div className="hero-figure">
            <b>{percent(m.detection_rate)}</b>
            <span>detected, {m.detected} of {m.judged} that could be judged</span>
            {m.possibly_detected > 0 && <small>{plural(m.possibly_detected, "possible detection")} without proof of the link to the run. They do not count as detected.</small>}
            <small>{plural(m.observed - m.judged, "expectation")} could not be judged, because telemetry was missing. They do not count as misses.</small>
          </div>
          <Funnel metrics={m} link={(v) => `/detections?verdict=${v}`} />
        </div>
      </Panel>
      <div className="stats">
        <Stat label="Median time to alert" value={seconds(m.median_latency_seconds)} />
        <Stat label="Mean alert quality" value={m.mean_quality ?? "-"} note="of 100" />
        <Stat label="Rules enabled" value={count(d.rules.enabled)} note={`of ${count(d.rules.total)}`} />
        <Stat label="Events stored" value={count(d.events)} note={plural(d.alerts, "alert")} />
      </div>
      <div className="columns wide-left">
        <Panel title="Needs attention" flush aside={<Link to="/detections">All verdicts</Link>}>
          {d.gaps.length === 0 ? <Empty title="Every latest verdict is Detected or Prevented" /> : (
            <Table label="Expectations that were not detected" head={["Verdict", "Technique", "What happened"]}>
              {d.gaps.map((g) => (
                <tr key={`${g.run_id}-${g.summary}`}>
                  <td><Verdict name={g.verdict} to={`/runs/${g.run_id}`} /></td>
                  <td><Technique id={g.technique} name={g.technique_name} /></td>
                  <td className="prose">{g.summary}</td>
                </tr>
              ))}
            </Table>
          )}
          {d.gaps_total > d.gaps.length && <p className="pager">{d.gaps.length} of {d.gaps_total}, worst first</p>}
        </Panel>
        <div className="stack">
          <Panel title="Open suggestions" aside={<Link to="/suggestions">Review</Link>}>
            {Object.keys(d.suggestions).length === 0 ? <p className="muted">None are open.</p> : (
              <ul className="counts">
                {(Object.entries(d.suggestions) as [SuggestionKind, number][]).sort((a, b) => b[1] - a[1]).map(([kind, n]) => (
                  <li key={kind}><Link to={`/suggestions?kind=${kind}`}>{KINDS[kind]}</Link><b>{n}</b></li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title="ATT&CK techniques" aside={<Link to="/coverage">Matrix</Link>}>
            <ul className="counts">
              {COVERAGE_ORDER.map((s) => <li key={s}><CoverageTag state={s} /><b>{count(d.coverage[s])}</b></li>)}
            </ul>
          </Panel>
        </div>
      </div>
      <div className="columns">
        <Panel title="Detection rate per campaign">
          {origin === "lab" ? <p className="muted">Campaigns run on synthetic data only.</p>
            : d.trend.length === 0 ? <p className="muted">No campaign yet.</p> : <Trend points={d.trend} />}
        </Panel>
        <Panel title="Recent runs" flush aside={<Link to="/runs">All runs</Link>}>
          <Table label="Recent runs" head={["Simulation", "Verdict", "Started"]}>
            {d.recent_runs.map((r) => (
              <tr key={r.id}>
                <td><Link to={`/runs/${r.id}`}>{r.simulation_name}</Link><small>{r.host}</small></td>
                <td><Verdict name={r.verdict} /></td>
                <td className="nowrap">{time(r.started_at)}</td>
              </tr>
            ))}
          </Table>
        </Panel>
      </div>
      <details className="panel">
        <summary>What the verdicts mean</summary>
        <VerdictLegend />
      </details>
    </div>
  );
}
