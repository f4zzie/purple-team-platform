import { seconds } from "../format";
import { useApi, useApp, useParam, useTitle } from "../hooks";
import type { Page, VerdictListItem } from "../types";
import { Empty, Load, PageHead, Pager, Search, Select, Table, Technique, Time } from "../ui";
import { Chain, chainOf, Verdict, VERDICT_ORDER, VERDICTS } from "../verdict";
import { OriginSwitch } from "./shared";

const LIMIT = 50;

export function Detections() {
  useTitle("Verdicts");
  const { origin } = useApp();
  const [verdict, setVerdict] = useParam("verdict");
  const [technique, setTechnique] = useParam("technique");
  const [offset, setOffset] = useParam("offset", "0");
  const list = useApi<Page<VerdictListItem>>("/verdicts", { origin, verdict, technique, limit: LIMIT, offset: Number(offset) });
  return (
    <>
      <PageHead title="Verdicts" lead="Every judged expectation of every run, newest first."><OriginSwitch /></PageHead>
      <div className="filters">
        <Select label="Verdict" value={verdict} onChange={setVerdict} options={[["", "Any"], ...VERDICT_ORDER.map((v) => [v, VERDICTS[v].label] as const)]} />
        <Search label="Technique" value={technique} onChange={setTechnique} placeholder="T1059.001" />
      </div>
      {verdict && VERDICTS[verdict as keyof typeof VERDICTS] && <p className="info-box">{VERDICTS[verdict as keyof typeof VERDICTS].meaning}</p>}
      <Load from={list}>
        {(page) => page.total === 0 ? <Empty title="No verdict fits these filters" /> : (
          <>
            <Table label="Verdicts" head={["Verdict", "Chain", "Simulation", "Technique", "Why", "Time to alert", "Run"]}>
              {page.items.map((v) => (
                <tr key={v.id}>
                  <td><Verdict name={v.verdict} to={`/runs/${v.run_id}`} /></td>
                  <td><Chain links={chainOf(v.verdict)} size="small" /></td>
                  <td>{v.simulation_name}<small>{v.host}</small></td>
                  <td><Technique id={v.technique} /></td>
                  <td className="prose">{v.summary}</td>
                  <td className="num">{seconds(v.latency_seconds)}</td>
                  <td className="nowrap"><Time value={v.started_at} /></td>
                </tr>
              ))}
            </Table>
            <Pager total={page.total} limit={LIMIT} offset={Number(offset)} onChange={(o) => setOffset(String(o))} />
          </>
        )}
      </Load>
    </>
  );
}
