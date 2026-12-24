import { expect, login, settled, test } from "./helpers";

/** The product's promise, through the interface only: a miss becomes a better rule, and the comparison proves it. */
test("a failed detection leads to an accepted rule and a measured improvement", async ({ page }) => {
  await login(page, "analyst");
  await page.getByRole("link", { name: "Campaigns", exact: true }).click();
  await page.getByRole("link", { name: "Demo: baseline validation" }).click();

  // The rule failed because the program was renamed. The page says so with the event's value.
  await page.getByRole("row", { name: /win-service-install/ }).getByRole("link", { name: "Missed: rule failed" }).click();
  const verdict = page.getByRole("region", { name: "Verdict: Missed: rule failed" });
  await expect(verdict.getByRole("list", { name: "Chain breaks at Rule" })).toBeVisible();
  await expect(verdict.locator(".failures").first()).toContainText("*\\sc.exe");
  await verdict.getByRole("button", { name: "Show logic" }).first().click();
  await expect(verdict.locator(".tree")).toContainText("selection selection_sc");

  // Accept the revision. It becomes version 2, which is not active yet.
  const card = page.getByRole("article", { name: /independent of the file name/ });
  await expect(card).toContainText("Validated offline: 1 hit on this run's evidence, 0 hits");
  await card.getByRole("button", { name: "Accept as draft" }).click();
  await page.getByLabel("Note").fill("Reviewed in the browser test");
  await page.getByRole("button", { name: "Save draft" }).click();
  await card.getByRole("link", { name: "Open rule, version 2" }).click();
  await expect(page.getByText("Version 2 is stored but not active. Version 1 still counts.")).toBeVisible();
  await expect(page.locator(".diff .add").first()).toBeVisible();

  // An accepted draft alone changes nothing: the re-run gives the same verdicts.
  const ruleUrl = page.url();
  await page.goto("/campaigns");
  await page.getByRole("link", { name: "Demo: baseline validation" }).click();
  await page.getByRole("button", { name: "Run again" }).click();
  await page.getByLabel("Name").fill("Re-run, draft not active");
  await page.getByRole("button", { name: "Run and compare" }).click();
  await expect(page.getByText("No verdict changed")).toBeVisible();

  // The user activates it. Now the same simulations with the same faults are detected.
  await page.goto(ruleUrl);
  await page.getByRole("button", { name: "Activate" }).click();
  await expect(page.getByText("Version 2 is active now")).toBeVisible();
  await page.goto("/campaigns");
  await page.getByRole("link", { name: "Demo: baseline validation" }).click();
  await page.getByRole("button", { name: "Run again" }).click();
  await page.getByLabel("Name").fill("Re-run, rule revised");
  await page.getByRole("button", { name: "Run and compare" }).click();
  await expect(page.locator(".delta")).toContainText("+5");
  await expect(page.getByText("so the difference comes from the rules")).toBeVisible();
  const row = page.getByRole("row", { name: /win-service-install/ });
  await expect(row).toContainText("Improved");
  await expect(row.getByRole("link", { name: "Missed: rule failed" })).toBeVisible();
  await expect(row.getByRole("link", { name: "Detected", exact: true })).toBeVisible();

  // The report states the same.
  const [report] = await Promise.all([page.waitForEvent("popup"), page.getByRole("link", { name: "Report" , exact: true }).click()]);
  await expect(report.locator("body")).toContainText("Re-run, rule revised");
  await expect(report.locator("body")).toContainText(/improved/i);
  await expect(report.locator("body")).toContainText(/synthetic/i);
});

test("a missing rule is drafted, enabled by the user, and closes the gap", async ({ page }) => {
  await login(page, "analyst", "/simulations/linux-ssh-authorized-key");
  await page.getByRole("button", { name: "Run synthetically" }).click();
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.getByRole("region", { name: "Verdict: Missed: no rule" })).toBeVisible();
  const card = page.getByRole("article", { name: /New rule for process_creation/ });
  await card.getByRole("button", { name: "Accept as draft" }).click();
  await page.getByRole("button", { name: "Save draft" }).click();
  await card.getByRole("link", { name: /Open rule/ }).click();
  await expect(page.locator(".facts")).toContainText("Disabled");
  await page.getByRole("button", { name: "Enable" }).click();
  await expect(page.locator(".facts")).toContainText("Enabled");

  await page.goto("/simulations/linux-ssh-authorized-key");
  await page.getByRole("button", { name: "Run synthetically" }).click();
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.getByRole("region", { name: "Verdict: Detected" })).toBeVisible();

  // The same behaviour without telemetry is a collection gap, not a failure of that rule.
  await page.goto("/simulations/linux-ssh-authorized-key");
  await page.getByRole("button", { name: "Run synthetically" }).click();
  // A host of its own: on a shared host, other runs of the same seconds deliver this feed.
  await page.getByLabel("Host name").fill("LNX-SILENT-01");
  await page.getByText("Inject faults").click();
  await page.getByLabel("Deliver no telemetry at all").check();
  await page.getByRole("button", { name: "Run", exact: true }).click();
  const gap = page.getByRole("region", { name: "Verdict: Telemetry missing" });
  await expect(gap).toContainText("This says nothing about the detection rules");
  await expect(gap.getByRole("list", { name: "Chain breaks at Telemetry" })).toBeVisible();
  await settled(page);
});
