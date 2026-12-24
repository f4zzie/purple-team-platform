import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, finished, get, post, setCsrf, setSignedOutHandler, url } from "./api";
import { Funnel } from "./charts";
import { percent, plural, seconds, time, words } from "./format";
import { useAction, useApi } from "./hooks";
import { newId } from "./pages/Rules";
import { describeFaults, ExplanationTree, NO_FAULTS } from "./pages/shared";
import type { Job, Metrics, VerdictName } from "./types";
import { Button, Diff, ErrorBox, Load } from "./ui";
import { Chain, chainOf, VERDICT_ORDER, VERDICTS } from "./verdict";

afterEach(cleanup);

const answer = (status: number, body: unknown) => new Response(status === 204 ? null : JSON.stringify(body), { status });

describe("format", () => {
  it("shows absent figures as absent, never as zero", () => {
    expect(percent(null)).toBe("-");
    expect(seconds(null)).toBe("-");
    expect(percent(0)).toBe("0%");
    expect(seconds(0)).toBe("0.0 s");
  });
  it("writes times in UTC and says so", () => {
    expect(time("2026-01-02T03:04:05+02:00")).toBe("2026-01-02 01:04:05Z");
  });
  it("uses readable units", () => {
    expect(seconds(1805.5)).toBe("30 min");
    expect(seconds(300)).toBe("5.0 min");
    expect(seconds(7200)).toBe("2.0 h");
    expect(plural(1, "event")).toBe("1 event");
    expect(plural(1200, "event")).toBe("1,200 events");
    expect(words("MISSED_NO_RULE")).toBe("Missed no rule");
  });
});

describe("api client", () => {
  const fetcher = vi.fn<typeof fetch>();
  beforeEach(() => {
    fetcher.mockReset();
    vi.stubGlobal("fetch", fetcher);
    setCsrf("token-1");
  });
  afterEach(() => vi.unstubAllGlobals());

  it("leaves out empty filters and encodes the rest", () => {
    expect(url("/rules", { q: "", technique: null, enabled: false, origin: "a&b" })).toBe("/api/v1/rules?enabled=false&origin=a%26b");
  });
  it("sends the CSRF token with changes only", async () => {
    fetcher.mockImplementation(() => Promise.resolve(answer(200, {})));
    await get("/x");
    await post("/x", { a: 1 });
    expect(fetcher.mock.calls[0]?.[1]?.headers).toEqual({});
    expect(fetcher.mock.calls[1]?.[1]?.headers).toEqual({ "X-CSRF-Token": "token-1", "Content-Type": "application/json" });
  });
  it("carries the server's message and request id", async () => {
    fetcher.mockResolvedValue(answer(422, { error: { code: "invalid", message: "No such field", request_id: "r-1" } }));
    await expect(get("/x")).rejects.toMatchObject({ message: "No such field", code: "invalid", status: 422, requestId: "r-1" });
  });
  it("explains an unreachable server and an unreadable answer", async () => {
    fetcher.mockRejectedValueOnce(new TypeError("failed"));
    await expect(get("/x")).rejects.toThrow(/cannot be reached/);
    fetcher.mockResolvedValueOnce(new Response("<html>", { status: 502 }));
    await expect(get("/x")).rejects.toThrow(/unreadable answer \(HTTP 502\)/);
  });
  it("signs out when the session is over, but not after a wrong password", async () => {
    const out = vi.fn();
    setSignedOutHandler(out);
    fetcher.mockResolvedValueOnce(answer(401, { error: { code: "bad_credentials", message: "x", request_id: "" } }));
    await expect(post("/auth/login")).rejects.toThrow();
    expect(out).not.toHaveBeenCalled();
    fetcher.mockResolvedValueOnce(answer(401, { error: { code: "unauthenticated", message: "x", request_id: "" } }));
    await expect(get("/x")).rejects.toThrow();
    expect(out).toHaveBeenCalledOnce();
  });
  it("shows loading, then the error with a working retry, then the data", async () => {
    function Probe() {
      return <Load from={useApi<{ name: string }>("/thing")}>{(d) => <p>{d.name}</p>}</Load>;
    }
    fetcher.mockResolvedValueOnce(answer(500, { error: { code: "internal", message: "Broken", request_id: "r-9" } }));
    render(<Probe />);
    expect(screen.getByRole("status").textContent).toContain("Loading");
    expect((await screen.findByRole("alert")).textContent).toContain("Broken");
    expect(screen.getByRole("alert").textContent).toContain("r-9");
    fetcher.mockResolvedValueOnce(answer(200, { name: "ready" }));
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("ready")).toBeTruthy();
  });
  it("runs an action once although the button is clicked twice", async () => {
    let finish = () => {};
    const work = vi.fn(() => new Promise<void>((resolve) => { finish = resolve; }));
    function Probe() {
      const action = useAction(work);
      return <Button busy={action.busy} onClick={() => void action.run()}>Go</Button>;
    }
    render(<Probe />);
    fireEvent.click(screen.getByRole("button"));
    fireEvent.click(screen.getByRole("button"));
    expect(work).toHaveBeenCalledOnce();
    expect(screen.getByRole<HTMLButtonElement>("button").disabled).toBe(true);
    finish();
    await waitFor(() => expect(screen.getByRole<HTMLButtonElement>("button").disabled).toBe(false));
  });
});

describe("verdicts", () => {
  it("breaks the chain at the link that the verdict names", () => {
    const broken = (v: VerdictName) => chainOf(v).find((l) => l.state === "broken")?.link;
    expect(broken("NOT_EXECUTED")).toBe("execution");
    expect(broken("TELEMETRY_MISSING")).toBe("telemetry");
    expect(broken("TELEMETRY_PARTIAL")).toBe("telemetry");
    expect(broken("MISSED_NO_RULE")).toBe("rule");
    expect(broken("MISSED_RULE_FAILED")).toBe("rule");
    expect(broken("MISSED_ALERT_NOT_RAISED")).toBe("alert");
    expect(broken("DETECTED_LATE")).toBe("latency");
    expect(broken("DETECTED")).toBeUndefined();
    for (const v of ["POSSIBLY_DETECTED", "PREVENTED", "EXECUTION_FAILED", "INSUFFICIENT_EVIDENCE"] as const) expect(broken(v)).toBeUndefined();
    expect(chainOf("TELEMETRY_MISSING").slice(2).every((l) => l.state === "skipped")).toBe(true);
  });
  it("says the state in words", () => {
    render(<Chain links={chainOf("MISSED_NO_RULE")} />);
    expect(screen.getByRole("list").getAttribute("aria-label")).toBe("Chain breaks at Rule");
    expect(screen.getByText("no match")).toBeTruthy();
    expect(screen.getAllByText("not judged")).toHaveLength(2);
  });
  it("does not call an unproven or prevented chain complete", () => {
    const label = (v: VerdictName) => {
      const { unmount } = render(<Chain links={chainOf(v)} />);
      const text = screen.getByRole("list").getAttribute("aria-label");
      unmount();
      return text;
    };
    expect(label("DETECTED")).toBe("Chain is complete");
    expect(label("POSSIBLY_DETECTED")).toBe("Chain is not confirmed");
    expect(label("PREVENTED")).toBe("Chain ends: execution prevented");
    expect(label("EXECUTION_FAILED")).toBe("Chain ends: execution ran, but failed");
    expect(label("INSUFFICIENT_EVIDENCE")).toBe("Chain ends: execution unclear");
  });
  it("shows a possible detection in a tone of its own, never as good", () => {
    expect(VERDICTS.POSSIBLY_DETECTED.tone).toBe("warn");
    expect(VERDICTS.POSSIBLY_DETECTED.meaning).toContain("not counted as detected");
  });
  it("has a distinct label and meaning for each verdict", () => {
    expect(new Set(VERDICT_ORDER.map((v) => VERDICTS[v].label)).size).toBe(12);
    expect(new Set(VERDICT_ORDER.map((v) => VERDICTS[v].meaning)).size).toBe(12);
  });
  it("adds the funnel up: every expectation is lost once or detected in time", () => {
    const verdicts: Metrics["verdicts"] = {
      DETECTED: 4, DETECTED_LATE: 1, MISSED_NO_RULE: 2, MISSED_RULE_FAILED: 1, MISSED_ALERT_NOT_RAISED: 1,
      TELEMETRY_PARTIAL: 1, TELEMETRY_MISSING: 2, NOT_EXECUTED: 1,
      POSSIBLY_DETECTED: 2, PREVENTED: 1, EXECUTION_FAILED: 1, INSUFFICIENT_EVIDENCE: 1,
    };
    const metrics = { expectations: 18, verdicts } as Metrics;
    render(<MemoryRouter><Funnel metrics={metrics} link={(v) => `/v/${v}`} /></MemoryRouter>);
    const values = screen.getAllByRole("listitem").map((li) => li.querySelector(".funnel-value b")?.textContent);
    expect(values).toEqual(["14", "11", "8", "7", "5", "4"]);
    expect(screen.getByRole("link", { name: "Missed: no rule" }).getAttribute("href")).toBe("/v/MISSED_NO_RULE");
  });
});

describe("evidence", () => {
  it("shows what the rule wanted and what the event had", () => {
    render(<ExplanationTree node={{
      kind: "and", label: "", matched: false, children: [
        { kind: "item", label: "Image|endswith", matched: false, field: "Image", expected: ["*\\sc.exe"], expected_total: 6, actual: "C:\\x.exe", source_field: "Image" },
        { kind: "item", label: "User", matched: false, field: "User", expected: ["a"], expected_total: 1, reason: "field_absent" },
      ],
    }} />);
    expect(screen.getByText("*\\sc.exe")).toBeTruthy();
    expect(screen.getByText("and 5 more")).toBeTruthy();
    expect(screen.getByText("C:\\x.exe")).toBeTruthy();
    expect(screen.getByText("The event has no such field")).toBeTruthy();
  });
  it("shows hostile telemetry as text", () => {
    const text = '<img src=x onerror="alert(1)">';
    const { container } = render(<ErrorBox error={new ApiError(text, 400, "", "")} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.textContent).toContain(text);
  });
  it("marks added and removed lines", () => {
    const { container } = render(<Diff text={"--- a\n+++ b\n@@ -1 +1 @@\n-old\n+new\n same"} />);
    expect([...container.querySelectorAll("pre span")].map((s) => s.className)).toEqual(["meta", "meta", "meta", "del", "add", ""]);
  });
  it("lists injected faults, and none for a clean run", () => {
    expect(describeFaults(NO_FAULTS)).toEqual([]);
    expect(describeFaults({})).toEqual([]);
    expect(describeFaults({ drop_feeds: ["*"], alert_delay_seconds: 1800, clock_skew_seconds: 45 })).toEqual(["all telemetry dropped", "alerts 30 min late", "clock +45 s"]);
  });
});

it("makes valid version 4 ids without crypto.randomUUID", () => {
  expect(newId()).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  expect(newId()).not.toBe(newId());
});

describe("background jobs", () => {
  const job = (state: Job["state"], error = ""): Job => ({ id: "j", kind: "evaluate", label: "", state, done: 0, total: 1, error, result: null });
  const answers = (...states: Job[]) => vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(states.shift()))));
  afterEach(() => vi.unstubAllGlobals());

  it("asks until the job is over", async () => {
    answers(job("queued"), job("running"), job("done"));
    expect((await finished(job("queued")))?.state).toBe("done");
    expect(fetch).toHaveBeenCalledTimes(3);
  });
  it("asks nothing when there is no job or it is over already", async () => {
    answers();
    expect(await finished(null)).toBeNull();
    expect((await finished(job("done")))?.state).toBe("done");
    expect(fetch).not.toHaveBeenCalled();
  });
  it("turns a failed job into an error with the server's reason", async () => {
    answers(job("failed", "The run was deleted while it was judged"));
    await expect(finished(job("queued"))).rejects.toThrow("The run was deleted while it was judged");
  });
});
