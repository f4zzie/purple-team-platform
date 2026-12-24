import { show } from "../format";
import { useApi, useParam, useTitle } from "../hooks";
import type { AuditEntry, Page } from "../types";
import { Empty, Load, PageHead, Pager, Search, Table, Time } from "../ui";

const LIMIT = 50;

export function Audit() {
  useTitle("Audit log");
  const [action, setAction] = useParam("action");
  const [actor, setActor] = useParam("actor");
  const [offset, setOffset] = useParam("offset", "0");
  const list = useApi<Page<AuditEntry>>("/audit", { action, actor, limit: LIMIT, offset: Number(offset) });
  return (
    <>
      <PageHead title="Audit log" lead="Every sign-in and every change. The database itself refuses to alter or delete entries." />
      <div className="filters"><Search label="Action starts with" value={action} onChange={setAction} placeholder="rule." /><Search label="Actor" value={actor} onChange={setActor} /></div>
      <Load from={list}>
        {(page) => page.total === 0 ? <Empty title="No entry fits these filters" /> : (
          <>
            <Table label="Audit log" head={["Time", "Actor", "Action", "Result", "Object", "Details", "Address"]}>
              {page.items.map((e) => (
                <tr key={e.id}><td className="nowrap"><Time value={e.at} /></td><td>{e.actor}</td><td><code>{e.action}</code></td>
                  <td><span className={e.outcome === "ok" ? "state" : "state state-failed"}>{e.outcome}</span></td>
                  <td>{e.object_type || "-"}{e.object_id && <small>{e.object_id}</small>}</td>
                  <td className="prose">{Object.entries(e.details).filter(([, v]) => v !== null).map(([k, v]) => <div key={k}><small className="inline">{k}</small> {show(v)}</div>)}</td>
                  <td>{e.ip || "-"}</td></tr>
              ))}
            </Table>
            <Pager total={page.total} limit={LIMIT} offset={Number(offset)} onChange={(o) => setOffset(String(o))} />
          </>
        )}
      </Load>
    </>
  );
}
