import { type Page } from "@playwright/test";
import { expect, login, settled, test } from "./helpers";

const shot = async (page: Page, name: string, full = false) => {
  await settled(page);
  await page.screenshot({ path: `../docs/screenshots/${name}.png`, fullPage: full });
};

/** Walks through docs/DEMO.md and takes its pictures from the running application. */
test("pictures of the demo", async ({ page }) => {
  test.setTimeout(180_000);
  await page.setViewportSize({ width: 1360, height: 860 });
  await login(page, "analyst");
  await shot(page, "overview");
  await page.goto("/simulations");
  await shot(page, "simulations");
  await page.goto("/coverage");
  await shot(page, "coverage");

  await page.goto("/campaigns");
  await page.getByRole("link", { name: "Demo: baseline validation" }).click();
  const campaign = page.url();
  await shot(page, "campaign");
  await page.getByRole("row", { name: /win-lsass-memory/ }).getByRole("link", { name: "Telemetry missing" }).click();
  await expect(page.getByRole("region", { name: /^Verdict/ })).toBeVisible();
  await shot(page, "run-telemetry-missing");
  await page.goto(campaign);
  await page.getByRole("row", { name: /win-service-install/ }).getByRole("link", { name: "Missed: rule failed" }).click();
  await expect(page.getByRole("region", { name: /^Verdict/ })).toBeVisible();
  await shot(page, "run-rule-failed");
  await page.locator(".timeline").scrollIntoViewIfNeeded();
  await page.getByRole("heading", { name: "Timeline" }).evaluate((e) => e.scrollIntoView());
  await shot(page, "timeline-suggestion");

  await page.getByRole("article", { name: /independent of the file name/ }).getByRole("button", { name: "Accept as draft" }).click();
  await shot(page, "accept-suggestion");
  await page.getByLabel("Note").fill("Reviewed: accepts renamed copies of sc.exe");
  await page.getByRole("button", { name: "Save draft" }).click();
  await page.getByRole("link", { name: "Open rule, version 2" }).click();
  await expect(page.locator(".diff .add").first()).toBeVisible();
  await page.getByRole("heading", { name: "Compare versions" }).evaluate((e) => e.scrollIntoView());
  await shot(page, "rule-diff");
  await page.getByRole("button", { name: "Activate" }).click();
  await expect(page.getByText("Version 2 is active now")).toBeVisible();

  // Drafts for the behaviours without a rule, accepted and enabled one by one.
  await page.goto("/suggestions?kind=new_rule");
  for (const title of [/process_creation: Code execution through rundll32/, /process_creation: SSH key added/, /Beaconing over DNS/]) {
    await page.goto("/suggestions?kind=new_rule");
    const card = page.getByRole("article", { name: title }).first();
    await card.getByRole("button", { name: "Accept as draft" }).click();
    await page.getByRole("button", { name: "Save draft" }).click();
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await page.goto("/rules?origin=suggestion&enabled=false");
    await page.getByRole("region", { name: "Rules" }).getByRole("link").first().click();
    await page.getByRole("button", { name: "Enable", exact: true }).click();
    await expect(page.locator(".facts")).toContainText("Enabled");
  }

  await page.goto(campaign);
  await page.getByRole("button", { name: "Run again" }).click();
  await page.getByLabel("Name").fill("Demo: after improvements");
  await page.getByRole("button", { name: "Run and compare" }).click();
  await expect(page.locator(".delta")).toContainText("+");
  await shot(page, "comparison");
  const report = page.getByRole("link", { name: "Report", exact: true });
  const [popup] = await Promise.all([page.waitForEvent("popup"), report.click()]);
  await popup.setViewportSize({ width: 1100, height: 800 });
  await popup.waitForLoadState();
  await popup.screenshot({ path: "../docs/screenshots/report.png" });

  await page.goto("/rules?tab=import");
  await page.getByLabel("Test against").selectOption("baseline");
  await page.getByRole("button", { name: "Test rule" }).click();
  await page.locator(".bench-row summary").first().click();
  await page.getByRole("heading", { name: "Test bench" }).evaluate((e) => e.scrollIntoView());
  await shot(page, "rule-bench");

  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/");
  await shot(page, "overview-dark");
  await page.emulateMedia({ colorScheme: "light" });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await shot(page, "overview-phone");
});
