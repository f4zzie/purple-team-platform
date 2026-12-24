import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { words } from "./format";
import type { ChainLink, CoverageState, Execution, VerdictName } from "./types";

export type Tone = "good" | "warn" | "bad" | "gap" | "idle";

interface Meta {
  label: string;
  tone: Tone;
  meaning: string;
  icon: ReactNode;
}

const circle = <circle cx="8" cy="8" r="6.2" fill="none" stroke="currentColor" strokeWidth="1.8" />;

const shield = "M8 1.4l5.6 2v4.2c0 3.4-2.3 5.8-5.6 7-3.3-1.2-5.6-3.6-5.6-7V3.4z";

export const VERDICTS: Record<VerdictName, Meta> = {
  PREVENTED: {
    label: "Prevented",
    tone: "good",
    meaning: "A security control on the host recorded that it blocked this run. Detection was not judged.",
    icon: (
      <>
        <path d={shield} fill="currentColor" />
        <path d="M5 8l2.1 2.1L11 6" fill="none" stroke="var(--panel)" strokeWidth="1.8" />
      </>
    ),
  },
  DETECTED: {
    label: "Detected",
    tone: "good",
    meaning: "The telemetry is there, and an alert that names this run's own event or process came in time.",
    icon: (
      <>
        <circle cx="8" cy="8" r="7" fill="currentColor" />
        <path d="M4.8 8.3l2.2 2.2 4.2-4.6" fill="none" stroke="var(--panel)" strokeWidth="1.9" />
      </>
    ),
  },
  DETECTED_LATE: {
    label: "Detected late",
    tone: "warn",
    meaning: "An alert matched, but it came after the time limit.",
    icon: (
      <>
        {circle}
        <path d="M8 4.4V8l2.4 1.8" fill="none" stroke="currentColor" strokeWidth="1.8" />
      </>
    ),
  },
  POSSIBLY_DETECTED: {
    label: "Possibly detected",
    tone: "warn",
    meaning: "A fitting alert exists, but only host and time, or a wrong order in time, link it to this run. It is not counted as detected.",
    icon: (
      <>
        <circle cx="8" cy="8" r="6.2" fill="none" stroke="currentColor" strokeWidth="1.8" strokeDasharray="2.6 2.3" />
        <path d="M6 6.4a2 2 0 1 1 2.9 1.8c-.6.3-.9.6-.9 1.2" fill="none" stroke="currentColor" strokeWidth="1.5" />
        <circle cx="8" cy="11.3" r=".95" fill="currentColor" />
      </>
    ),
  },
  MISSED_NO_RULE: {
    label: "Missed: no rule",
    tone: "bad",
    meaning: "The telemetry is there, but no enabled rule covers the behaviour.",
    icon: (
      <>
        {circle}
        <path d="M3.8 12.2l8.4-8.4" stroke="currentColor" strokeWidth="1.8" />
      </>
    ),
  },
  MISSED_RULE_FAILED: {
    label: "Missed: rule failed",
    tone: "bad",
    meaning: "The telemetry is there and a relevant rule exists, but its logic did not match.",
    icon: (
      <>
        <rect x="1.4" y="1.4" width="13.2" height="13.2" rx="2.4" fill="currentColor" />
        <path d="M5.2 5.2l5.6 5.6m0-5.6l-5.6 5.6" stroke="var(--panel)" strokeWidth="1.9" />
      </>
    ),
  },
  MISSED_ALERT_NOT_RAISED: {
    label: "Missed: no alert raised",
    tone: "bad",
    meaning: "The rule matches the stored telemetry, but the SIEM raised no alert.",
    icon: (
      <>
        <path d="M4 11V7.4a4 4 0 0 1 8 0V11l1.2 1.4H2.8z" fill="none" stroke="currentColor" strokeWidth="1.7" />
        <path d="M2 2l12 12.4" stroke="currentColor" strokeWidth="1.7" />
      </>
    ),
  },
  TELEMETRY_PARTIAL: {
    label: "Telemetry partial",
    tone: "gap",
    meaning: "Some expected telemetry is absent, so nothing is claimed about detection.",
    icon: (
      <>
        {circle}
        <path d="M8 1.8a6.2 6.2 0 0 1 0 12.4z" fill="currentColor" />
      </>
    ),
  },
  TELEMETRY_MISSING: {
    label: "Telemetry missing",
    tone: "gap",
    meaning: "The event source delivered nothing: a collection gap, not a detection failure.",
    icon: <circle cx="8" cy="8" r="6.2" fill="none" stroke="currentColor" strokeWidth="1.8" strokeDasharray="2.6 2.3" />,
  },
  INSUFFICIENT_EVIDENCE: {
    label: "Insufficient evidence",
    tone: "gap",
    meaning: "The agent took the job but never reported a result, so it is not known whether the simulation ran.",
    icon: (
      <>
        <rect x="1.9" y="1.9" width="12.2" height="12.2" rx="2.4" fill="none" stroke="currentColor" strokeWidth="1.8" strokeDasharray="2.6 2.1" />
        <path d="M5 8h6" stroke="currentColor" strokeWidth="1.8" />
      </>
    ),
  },
  EXECUTION_FAILED: {
    label: "Ran, but failed",
    tone: "idle",
    meaning: "The program started and ended with an error or was stopped, without the expected traces. This alone does not mean that something prevented it.",
    icon: (
      <>
        <path d="M8 1.8l6.6 12H1.4z" fill="none" stroke="currentColor" strokeWidth="1.6" />
        <path d="M8 6v4m0 1.4v1.2" stroke="currentColor" strokeWidth="1.6" />
      </>
    ),
  },
  NOT_EXECUTED: {
    label: "Not executed",
    tone: "idle",
    meaning: "The simulation did not run, so nothing was evaluated.",
    icon: <path d="M3 8h10" stroke="currentColor" strokeWidth="2.2" />,
  },
};

export const VERDICT_ORDER = Object.keys(VERDICTS) as VerdictName[];

export function VerdictIcon({ name }: { name: VerdictName }) {
  return (
    <svg className={`vicon tone-${VERDICTS[name].tone}`} viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
      {VERDICTS[name].icon}
    </svg>
  );
}

export function Verdict({ name, to }: { name: VerdictName | null; to?: string }) {
  if (!name) return <span className="verdict muted">Not evaluated</span>;
  const body = (
    <>
      <VerdictIcon name={name} />
      {VERDICTS[name].label}
    </>
  );
  return to ? (
    <Link className="verdict" to={to} title={VERDICTS[name].meaning}>
      {body}
    </Link>
  ) : (
    <span className="verdict" title={VERDICTS[name].meaning}>
      {body}
    </span>
  );
}

export const EXECUTION: Record<Execution, string> = {
  EXECUTED: "Executed",
  EXECUTION_FAILED: "Started, but failed",
  PREVENTED: "Prevented by a control",
  NOT_EXECUTED: "Not executed",
  UNKNOWN: "Unknown, the result was lost",
};

const LINKS: Record<string, { label: string; ok: string; broken: string }> = {
  execution: { label: "Execution", ok: "ran", broken: "did not run" },
  telemetry: { label: "Telemetry", ok: "complete", broken: "incomplete" },
  rule: { label: "Rule", ok: "matches", broken: "no match" },
  alert: { label: "Alert", ok: "raised", broken: "not raised" },
  latency: { label: "In time", ok: "yes", broken: "too late" },
};

const OUTCOMES: Record<string, string> = { unknown: "unclear", failed: "ran, but failed", prevented: "prevented" };

/** The five links between a behaviour and a timely alert, and the one that broke. */
export function Chain({ links, size = "large" }: { links: ChainLink[]; size?: "large" | "small" }) {
  const broken = links.find((l) => l.state === "broken");
  const other = links.find((l) => l.state in OUTCOMES);
  const text = broken ? `Chain breaks at ${LINKS[broken.link]?.label ?? broken.link}`
    : other && links.some((l) => l.state === "skipped") ? `Chain ends: execution ${OUTCOMES[other.state]}`
      : links.some((l) => l.state === "unknown") ? "Chain is not confirmed" : "Chain is complete";
  if (size === "small") {
    return (
      <span className="chain-small" role="img" aria-label={text} title={text}>
        {links.map((l) => (
          <i key={l.link} className={`link-${l.state}`} />
        ))}
      </span>
    );
  }
  return (
    <ol className="chain" aria-label={text}>
      {links.map((l) => {
        const info = LINKS[l.link] ?? { label: words(l.link), ok: "ok", broken: "broken" };
        const state = l.state === "ok" ? info.ok : l.state === "broken" ? info.broken : OUTCOMES[l.state] ?? "not judged";
        return (
          <li key={l.link} className={`link-${l.state}`}>
            <span className="chain-node" aria-hidden="true" />
            <b>{info.label}</b>
            <span>{state}</span>
          </li>
        );
      })}
    </ol>
  );
}

/** The chain follows from the verdict alone, which is enough for lists. */
export function chainOf(name: VerdictName): ChainLink[] {
  const at = {
    NOT_EXECUTED: 0, INSUFFICIENT_EVIDENCE: 0, EXECUTION_FAILED: 0, PREVENTED: 0, TELEMETRY_MISSING: 1, TELEMETRY_PARTIAL: 1,
    MISSED_NO_RULE: 2, MISSED_RULE_FAILED: 2, POSSIBLY_DETECTED: 2, MISSED_ALERT_NOT_RAISED: 3, DETECTED_LATE: 4, DETECTED: 5,
  }[name];
  const special: Partial<Record<VerdictName, ChainLink["state"]>> = {
    INSUFFICIENT_EVIDENCE: "unknown", EXECUTION_FAILED: "failed", PREVENTED: "prevented", POSSIBLY_DETECTED: "unknown",
  };
  const rest = name === "POSSIBLY_DETECTED" ? "unknown" : "skipped";
  return Object.keys(LINKS).map((link, i) => ({ link, state: i < at ? "ok" : i === at ? special[name] ?? "broken" : rest }));
}

export const COVERAGE: Record<CoverageState, { label: string; mark: string }> = {
  validated_detected: { label: "Tested, detected", mark: "✓" },
  validated_prevented: { label: "Tested, prevented", mark: "P" },
  possibly_detected: { label: "Tested, unconfirmed", mark: "~" },
  validated_failing: { label: "Tested, missed", mark: "✕" },
  telemetry_gap: { label: "Telemetry gap", mark: "?" },
  rule_only: { label: "Rule only, untested", mark: "R" },
  no_rule: { label: "No rule", mark: "" },
};
export const COVERAGE_ORDER = Object.keys(COVERAGE) as CoverageState[];

export function CoverageTag({ state }: { state: CoverageState }) {
  return (
    <span className="verdict">
      <i className={`swatch cov-${state}`} aria-hidden="true">
        {COVERAGE[state].mark}
      </i>
      {COVERAGE[state].label}
    </span>
  );
}
