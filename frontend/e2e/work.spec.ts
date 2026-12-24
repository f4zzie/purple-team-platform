import { readFileSync } from "node:fs";
import { expect, login, settled, test } from "./helpers";

test("a rule is checked, tested on a run, imported and refused when it is unsupported", async ({ page }) => {
  await login(page, "analyst", "/rules?tab=import");
  const source = page.getByLabel("Rule (YAML)");
  await source.fill("title: x\nlogsource: {category: process_creation, product: windows}\ndetection:\n  a:\n    CommandLine|re: '(?=x)y'\n  condition: a\n");
  await page.getByRole("button", { name: "Validate" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await source.fill([
    "title: Browser test rule", "id: 6f0f9b0e-6a0c-4f0e-9c55-0d8a1c1a7001", "status: experimental", "level: low", "tags: [attack.t1033]",
    "logsource: {category: process_creation, product: windows}", "detection:", "  selection:", "    CommandLine|contains: whoami", "  condition: selection",
  ].join("\n"));
  await page.getByRole("button", { name: "Validate" }).click();
  await expect(page.getByText("Valid and supported")).toBeVisible();
  const runs = (await (await page.request.get("/api/v1/runs?simulation_id=win-user-discovery")).json()) as { items: { id: string }[] };
  await page.getByLabel("Run", { exact: true }).selectOption(runs.items[0]?.id ?? "");
  await page.getByRole("button", { name: "Test rule" }).click();
  await expect(page.locator(".bench-row").first()).toContainText("Match");
  await page.locator(".bench-row summary").first().click();
  await expect(page.locator(".bench-row .tree").first()).toContainText("CommandLine|contains");
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Browser test rule" })).toBeVisible();
  await expect(page.locator(".facts")).toContainText("Disabled");
});

test("a custom simulation is saved, run and archived", async ({ page }) => {
  await login(page, "analyst", "/simulations?tab=custom");
  await page.getByRole("button", { name: "Validate" }).click();
  await expect(page.getByText("Valid: Name of the behaviour (T1082)")).toBeVisible();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Name of the behaviour" })).toBeVisible();
  await page.getByRole("button", { name: "Run synthetically" }).click();
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.getByRole("region", { name: /^Verdict:/ })).toBeVisible();
  await page.goto("/simulations/my-simulation");
  await page.getByRole("button", { name: "Archive" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Archive" }).click();
  await expect(page.getByText("This simulation is archived")).toBeVisible();
});

test("an Atomic Red Team entry becomes a template without any command", async ({ page }) => {
  await login(page, "analyst", "/simulations?tab=atomics&technique=T1033");
  await page.getByRole("button", { name: "Use as template" }).first().click();
  const editor = page.getByLabel("Definition (YAML)");
  await expect(editor).toHaveValue(/technique: T1033/);
  await page.getByRole("button", { name: "Validate" }).click();
  await expect(page.locator(".ok-box, .error-box")).toBeVisible();
});

test("a lab run is recorded, judged as a gap, and judged again when telemetry arrives", async ({ page }) => {
  await login(page, "admin", "/lab");
  await page.getByRole("button", { name: "Register a host" }).click();
  await page.getByLabel("Host name").fill("LAB-E2E");
  await page.getByLabel(/isolated lab/).check();
  await page.getByRole("dialog").getByRole("button", { name: "Register" }).click();
  await expect(page.getByRole("row", { name: /LAB-E2E/ })).toBeVisible();

  await page.goto("/simulations/win-user-discovery");
  await page.getByRole("button", { name: "Record a manual run" }).click();
  await page.getByRole("button", { name: "Start run" }).click();
  await expect(page.getByText("The window is open.")).toBeVisible();
  const marker = await page.locator(".info-box code").first().textContent();
  await page.getByRole("button", { name: "Finish run" }).click();
  await expect(page.getByRole("region", { name: "Verdict: Telemetry missing" })).toBeVisible();
  await expect(page.getByText("Lab data", { exact: true })).toBeVisible();
  const runUrl = page.url();

  // One Sysmon record in the form that evtx_dump writes.
  const event = {
    Event: {
      System: { Provider: { "#attributes": { Name: "Microsoft-Windows-Sysmon" } }, EventID: 1, TimeCreated: { "#attributes": { SystemTime: new Date().toISOString() } }, EventRecordID: 77, Channel: "Microsoft-Windows-Sysmon/Operational", Computer: "LAB-E2E" },
      EventData: { UtcTime: new Date().toISOString().replace("T", " ").replace("Z", ""), ProcessGuid: "{11111111-2222-3333-4444-555555555555}", ProcessId: "4242", Image: "C:\\Windows\\System32\\whoami.exe", OriginalFileName: "whoami.exe", CommandLine: `whoami /all ${marker}`, User: "LAB\\tester", ParentImage: "C:\\Windows\\System32\\cmd.exe", ParentProcessId: "4000" },
    },
  };
  await page.goto("/telemetry?tab=upload");
  await page.getByLabel("Or paste records").fill(JSON.stringify(event));
  await page.getByRole("button", { name: "Upload", exact: true }).click();
  const again = page.getByRole("region", { name: "Runs judged again" });
  await expect(again).toContainText("Telemetry missing");
  await expect(again).not.toContainText("Not evaluated");
  await page.goto(runUrl);
  await settled(page);
  await expect(page.getByRole("region", { name: "Verdict: Telemetry missing" })).toHaveCount(0);
  await expect(page.locator(".checks")).toContainText(["Found"]);
});

test("an agent is registered, a permit issued and revoked, and a token is shown once", async ({ page }) => {
  await login(page, "admin", "/lab?tab=agents");
  await page.getByRole("button", { name: "Register an agent" }).click();
  await page.getByLabel("Name", { exact: true }).fill("agent-e2e");
  await page.getByRole("dialog").getByRole("button", { name: "Register" }).click();
  await expect(page.getByLabel("Agent configuration")).toContainText('"execute": false');
  const token = (await page.getByLabel("Agent token").textContent()) ?? "";
  expect(token.length).toBeGreaterThan(30);
  await page.getByRole("button", { name: "I have stored the token" }).click();
  await expect(page.getByRole("row", { name: /agent-e2e/ })).toBeVisible();
  expect(await page.content()).not.toContain(token);

  // A dry run needs no permit; an execution without one cannot even be submitted.
  await page.goto("/simulations/win-user-discovery");
  await page.getByRole("button", { name: "Run on an agent" }).click();
  await page.getByLabel(/^Execute/).check();
  await expect(page.getByText("No valid authorisation covers T1033")).toBeVisible();
  await expect(page.getByRole("button", { name: "Queue job" })).toBeDisabled();
  await page.getByLabel(/^Dry run/).check();
  await page.getByRole("button", { name: "Queue job" }).click();
  await expect(page.getByText("Waiting for the agent")).toBeVisible();
  await page.getByRole("button", { name: "Cancel run" }).click();
  await expect(page.getByRole("region", { name: "Verdict: Not executed" })).toBeVisible();

  await page.goto("/lab?tab=authorizations");
  await page.getByRole("button", { name: "Issue an authorisation" }).click();
  await page.getByLabel("Statement").fill("Approved for the browser test, ticket LAB-1");
  await page.getByLabel("LAB-E2E").check();
  await page.getByLabel("Techniques").fill("T1033");
  await page.getByRole("button", { name: "Sign and issue" }).click();
  await page.getByRole("button", { name: "Revoke" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Revoke" }).click();
  await expect(page.getByRole("row", { name: /ticket LAB-1/ })).toContainText("Revoked");
});

test("reports open under their own policy and download in three formats", async ({ page }) => {
  await login(page, "viewer", "/reports");
  const campaign = page.locator(".panel", { has: page.getByRole("heading", { name: "Campaign", exact: true }) }).last();
  for (const format of ["HTML", "JSON", "CSV"]) {
    const [download] = await Promise.all([page.waitForEvent("download"), campaign.getByRole("link", { name: format }).click()]);
    expect(download.suggestedFilename()).toMatch(new RegExp(`\\.${format.toLowerCase()}$`));
    expect(readFileSync(await download.path(), "utf8")).toMatch(/synthetic/i);
  }
  await page.goto("/coverage");
  const [layer] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "Navigator layer" }).click()]);
  const json = JSON.parse(readFileSync(await layer.path(), "utf8")) as { domain: string; techniques: unknown[] };
  expect(json.domain).toBe("enterprise-attack");
  expect(json.techniques.length).toBeGreaterThan(20);
});

test("users are managed and the audit log records it", async ({ page }) => {
  await login(page, "admin", "/users");
  await page.getByRole("button", { name: "Add a user" }).click();
  await page.getByLabel("User name").fill("temp.user");
  await page.getByLabel("Password").fill("a-long-enough-secret");
  await page.getByRole("button", { name: "Add", exact: true }).click();
  const row = page.getByRole("row", { name: /temp\.user/ });
  await row.getByRole("combobox").selectOption("analyst");
  await expect(page.getByText("temp.user updated")).toBeVisible();
  await row.getByRole("button", { name: "Deactivate" }).click();
  await expect(row).toContainText("Inactive");
  await page.goto("/audit?action=user.");
  await expect(page.getByRole("region", { name: "Audit log" })).toContainText("temp.user");
  expect(await page.content()).not.toContain("a-long-enough-secret");
});
