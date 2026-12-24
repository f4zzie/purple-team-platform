import { useId, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { clock, percent, plural, seconds, time } from "./format";
import type { Metrics, Overview, RunAlert, RunDetail, RunEvent, VerdictName } from "./types";
import { Verdict, VERDICTS } from "./verdict";

/** Where expectations drop out of the detection chain. Every bar is a count out of the same total. */
export function Funnel({ metrics, link }: { metrics: Metrics; link: (verdict: VerdictName) => string }) {
  const v = metrics.verdicts;
  const stages: { label: string; loss: VerdictName[] }[] = [
    { label: "Executed", loss: ["NOT_EXECUTED", "INSUFFICIENT_EVIDENCE", "EXECUTION_FAILED", "PREVENTED"] },
    { label: "Telemetry complete", loss: ["TELEMETRY_MISSING", "TELEMETRY_PARTIAL"] },
    { label: "Rule matches", loss: ["MISSED_NO_RULE", "MISSED_RULE_FAILED"] },
    { label: "Alert raised", loss: ["MISSED_ALERT_NOT_RAISED"] },
    { label: "Alert confirmed", loss: ["POSSIBLY_DETECTED"] },
    { label: "In time", loss: ["DETECTED_LATE"] },
  ];
  const total = metrics.expectations;
  let left = total;
  return (
    <ol className="funnel">
      {stages.map(({ label, loss }) => {
        left -= loss.reduce((sum, name) => sum + v[name], 0);
        const lost = loss.filter((name) => v[name] > 0);
        return (
          <li key={label}>
            <span className="funnel-label">{label}</span>
            <span className="funnel-track" aria-hidden="true">
              <i style={{ width: total ? `${(left / total) * 100}%` : 0 }} />
            </span>
            <span className="funnel-value">
              <b>{left}</b> <small>of {total}</small>
            </span>
            <span className="funnel-loss">
              {lost.length === 0 && <span className="muted">none lost here</span>}
              {lost.map((name) => (
                <span key={name}>
                  <b>{v[name]}</b> <Verdict name={name} to={link(name)} />
                </span>
              ))}
            </span>
          </li>
        );
      })}
    </ol>
  );
}

const W = 640;
const H = 190;
const PAD = { left: 44, right: 56, top: 14, bottom: 30 };

/** Detection rate per campaign, oldest first. */
export function Trend({ points }: { points: Overview["trend"] }) {
  const [active, setActive] = useState<number>();
  const [table, setTable] = useState(false);
  const shown = points.filter((p) => p.metrics.detection_rate !== null);
  const x = (i: number) =>
    shown.length === 1 ? (PAD.left + W - PAD.right) / 2 : PAD.left + (i * (W - PAD.left - PAD.right)) / (shown.length - 1);
  const y = (rate: number) => PAD.top + (1 - rate) * (H - PAD.top - PAD.bottom);
  const at = (i: number) => y(shown[i]?.metrics.detection_rate ?? 0);
  const point = active === undefined ? undefined : shown[active];
  const last = shown.length - 1;
  return (
    <div className="chart">
      <button type="button" className="btn quiet chart-switch" onClick={() => setTable(!table)}>
        {table ? "Show chart" : "Show table"}
      </button>
      {table ? (
        <table>
          <thead><tr><th scope="col">Campaign</th><th scope="col">Date</th><th scope="col" className="num">Rate</th><th scope="col" className="num">Detected</th></tr></thead>
          <tbody>
            {shown.map((p) => (
              <tr key={p.id}>
                <td><Link to={`/campaigns/${p.id}`}>{p.name}</Link></td>
                <td>{time(p.created_at)}</td>
                <td className="num">{percent(p.metrics.detection_rate)}</td>
                <td className="num">{p.metrics.detected} of {p.metrics.judged}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div className="plot">
          <svg viewBox={`0 0 ${W} ${H}`} role="group" aria-label="Detection rate per campaign">
            {[0, 0.5, 1].map((r) => (
              <g key={r}>
                <line x1={PAD.left} x2={W - PAD.right} y1={y(r)} y2={y(r)} className={r === 0 ? "axis" : "grid"} />
                <text x={PAD.left - 8} y={y(r) + 4} textAnchor="end">{r * 100}%</text>
              </g>
            ))}
            {shown.length > 1 && <polyline className="trend-line" points={shown.map((_, i) => `${x(i)},${at(i)}`).join(" ")} />}
            {shown.map((p, i) => (
              <g key={p.id}>
                <circle className="trend-dot" cx={x(i)} cy={at(i)} r={active === i ? 6 : 4.5} />
                <a href={`/campaigns/${p.id}`} aria-label={`${p.name}: ${percent(p.metrics.detection_rate)}, ${p.metrics.detected} of ${p.metrics.judged}`}
                  onMouseEnter={() => setActive(i)} onMouseLeave={() => setActive(undefined)}
                  onFocus={() => setActive(i)} onBlur={() => setActive(undefined)}>
                  <rect x={x(i) - 18} y={PAD.top} width={36} height={H - PAD.top - PAD.bottom} fill="transparent" />
                </a>
              </g>
            ))}
            {last >= 0 && <text className="end-label" x={x(last) + 11} y={at(last) + 4}>{percent(shown[last]?.metrics.detection_rate)}</text>}
            {last >= 0 && <text x={x(0)} y={H - 8} textAnchor={last ? "start" : "middle"}>{time(shown[0]?.created_at).slice(0, 16)}</text>}
            {last > 0 && <text x={x(last)} y={H - 8} textAnchor="end">{time(shown[last]?.created_at).slice(0, 16)}</text>}
          </svg>
          {point && active !== undefined && (
            <div className="tip" style={{ left: `${(x(active) / W) * 100}%`, top: `${(at(active) / H) * 100}%` }}>
              <b>{percent(point.metrics.detection_rate)}</b> {point.metrics.detected} of {point.metrics.judged} judged
              <br />{point.name}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

interface Mark { id: string; x: number; lane: 0 | 1 | 2; label: string; detail: string; kind: string }
const LANES = ["Evidence", "Other events", "Alerts"];
const TW = 1000;
const LEFT = 104;
const LANE_H = 38;

/** Events and alerts of a run on one clock. The scale is linear, so a late alert looks late. */
export function Timeline({ run, onSelect }: { run: RunDetail; onSelect: (kind: "event" | "alert", id: string) => void }) {
  const [active, setActive] = useState<Mark>();
  const box = useRef<HTMLDivElement>(null);
  const id = useId();
  if (!run.started_at || !run.ended_at) return null;
  const evidence = new Set(run.verdicts.flatMap((v) => v.event_ids));
  const skew = (run.clock_skew_seconds ?? 0) * 1000;
  const start = Date.parse(run.started_at);
  const end = Date.parse(run.ended_at);
  const eventTime = (e: RunEvent) => Date.parse(e.timestamp) - skew;
  // Alerts that belong to other activity may lie a day away; they must not squeeze the run.
  const alerts = run.alerts.filter((a) => a.role !== "related" || Date.parse(a.timestamp) < end + 86_400_000);
  const linked = run.events.filter((e) => !e.outside_window);
  const times = [start, end, ...linked.map(eventTime), ...alerts.map((a) => Date.parse(a.timestamp))];
  const low = Math.min(...times);
  const high = Math.max(...times, low + 1000);
  const x = (t: number) => LEFT + ((t - low) / (high - low)) * (TW - LEFT - 24);
  const marks: Mark[] = [
    ...linked.map((e): Mark => ({
      id: e.id, x: x(eventTime(e)), lane: evidence.has(e.id) ? 0 : 1, label: e.summary, kind: evidence.has(e.id) ? "evidence" : "other",
      detail: `${clock(e.timestamp)}, ${e.source}, linked by ${e.method.replaceAll("_", " ")}`,
    })),
    ...alerts.map((a: RunAlert): Mark => ({
      id: a.id, x: x(Date.parse(a.timestamp)), lane: 2, label: a.rule_name, kind: `alert ${a.role}`,
      detail: `${clock(a.timestamp)}, ${a.severity}, ${a.role}`,
    })),
  ];
  const budget = Math.min(...run.verdicts.map((v) => v.max_latency_seconds));
  const firstCause = Math.min(...linked.filter((e) => evidence.has(e.id)).map(eventTime));
  const limit = Number.isFinite(firstCause) && Number.isFinite(budget) ? firstCause + budget * 1000 : undefined;
  const height = LANE_H * 3 + 34;
  const span = (high - low) / 1000;
  return (
    <div className="timeline" ref={box}>
      <svg viewBox={`0 0 ${TW} ${height}`} role="group" aria-labelledby={id}>
        <title id={id}>{`${plural(linked.length, "event")} and ${plural(alerts.length, "alert")} within ${seconds(span)}`}</title>
        <rect className="window" x={x(start)} y={4} width={Math.max(2, x(end) - x(start))} height={LANE_H * 3} />
        {LANES.map((name, i) => (
          <g key={name}>
            <text x={0} y={4 + LANE_H * i + LANE_H / 2 + 4}>{name}</text>
            <line className="grid" x1={LEFT} x2={TW - 24} y1={4 + LANE_H * i + LANE_H / 2} y2={4 + LANE_H * i + LANE_H / 2} />
          </g>
        ))}
        {limit !== undefined && limit <= high && (
          <g>
            <line className="limit" x1={x(limit)} x2={x(limit)} y1={4} y2={LANE_H * 3 + 4} />
            <text x={x(limit) + 6} y={16}>limit {seconds(budget)}</text>
          </g>
        )}
        {marks.map((m) => {
          const cy = 4 + LANE_H * m.lane + LANE_H / 2;
          const kind = m.lane === 2 ? "alert" : "event";
          return (
            <g key={`${kind}-${m.id}`} className={`mark ${m.kind}`} role="button" tabIndex={0} aria-label={`${kind}: ${m.label}. ${m.detail}`}
              onClick={() => onSelect(kind, m.id)}
              onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelect(kind, m.id); } }}
              onMouseEnter={() => setActive(m)} onMouseLeave={() => setActive(undefined)} onFocus={() => setActive(m)} onBlur={() => setActive(undefined)}>
              <circle cx={m.x} cy={cy} r={12} fill="transparent" />
              {m.lane === 2 ? (
                <path d={`M${m.x} ${cy - 7}l7 12h-14z`} />
              ) : (
                <circle cx={m.x} cy={cy} r={m.lane === 0 ? 5.5 : 4} />
              )}
            </g>
          );
        })}
        <text x={LEFT} y={height - 6}>{clock(new Date(low).toISOString())}</text>
        <text x={TW - 24} y={height - 6} textAnchor="end">{`${clock(new Date(high).toISOString())} (+${seconds(span)})`}</text>
      </svg>
      {active && (
        <div className="tip" style={{ left: `${(Math.min(Math.max(active.x, 160), TW - 160) / TW) * 100}%`, top: `${((4 + LANE_H * active.lane) / height) * 100}%` }}>
          <b>{active.label.slice(0, 140)}</b>
          <br />{active.detail}
        </div>
      )}
      <ul className="legend">
        <li><i className="key window" />Run window</li>
        <li><i className="key evidence" />Event used as evidence</li>
        <li><i className="key other" />Other event in the window</li>
        <li><i className="key alert" />Alert</li>
        <li><i className="key alert odd" />Duplicate or unrelated alert</li>
      </ul>
    </div>
  );
}

export function VerdictLegend() {
  return (
    <dl className="verdict-legend">
      {Object.entries(VERDICTS).map(([name, info]) => (
        <div key={name}>
          <dt><Verdict name={name as VerdictName} /></dt>
          <dd>{info.meaning}</dd>
        </div>
      ))}
    </dl>
  );
}
