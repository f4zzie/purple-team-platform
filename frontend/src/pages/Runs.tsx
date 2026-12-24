import { Link } from "react-router-dom";
import { words } from "../format";
import { useApi, useApp, useParam, useTitle } from "../hooks";
import type { Page, RunRow } from "../types";
import { Empty, Load, PageHead, Pager, Select, Table, Time } from "../ui";
import { Verdict, VERDICT_ORDER, VERDICTS } from "../verdict";
import { describeFaults, OriginSwitch, RunState } from "./shared";

const LIMIT = 50;

export function Runs() {
  useTitle("Runs");
  const { origin } = useApp();
  const [verdict, setVerdict] = useParam("verdict");
  const [offset, setOffset] = useParam("offset", "0");
  const list = useApi<Page<RunRow>>("/runs", { origin, verdict, limit: LIMIT, offset: Number(offset) });
  return (
    <>
      <PageHead title="Runs" lead="One run is one simulation on one host in one time window."><OriginSwitch /></PageHead>
      <div className="filters">
        <Select label="Verdict" value={verdict} onChange={setVerdict} options={[["", "Any"], ...VERDICT_ORDER.map((v) => [v, VERDICTS[v].label] as const)]} />
      </div>
      <Load from={list}>
        {(page) => page.total === 0 ? (
          <Empty title="No runs here">Choose a simulation under <Link to="/simulations">Simulations</Link> to start one.</Empty>
        ) : (
          <>
            <Table label="Runs" head={["Simulation", "Verdict", "Status", "Host", "Started", "Mode"]}>
              {page.items.map((r) => {
                const faults = describeFaults(r.options);
                return (
                  <tr key={r.id}>
                    <td><Link to={`/runs/${r.id}`}>{r.simulation_name}</Link>{faults.length > 0 && <small>Injected: {faults.join(", ")}</small>}</td>
                    <td><Verdict name={r.verdict} /></td>
                    <td><RunState status={r.status} reason={r.status_reason} /></td>
                    <td>{r.host}</td>
                    <td className="nowrap"><Time value={r.started_at} /></td>
                    <td>{words(r.mode)}</td>
                  </tr>
                );
              })}
            </Table>
            <Pager total={page.total} limit={LIMIT} offset={Number(offset)} onChange={(o) => setOffset(String(o))} />
          </>
        )}
      </Load>
    </>
  );
}
