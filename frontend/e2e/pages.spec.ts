import AxeBuilder from "@axe-core/playwright";
import { expect, login, settled, test } from "./helpers";

const PAGES = [
  "/", "/simulations", "/simulations?tab=atomics", "/simulations?tab=custom", "/simulations/win-user-discovery", "/campaigns",
  "/campaigns/compare", "/runs", "/detections", "/coverage", "/coverage?technique=T1059.001", "/telemetry", "/telemetry?tab=events",
  "/telemetry?tab=alerts", "/telemetry?tab=batches", "/telemetry?tab=upload", "/telemetry?tab=wazuh", "/suggestions", "/rules",
  "/rules?tab=import", "/reports", "/lab", "/lab?tab=authorizations", "/lab?tab=agents", "/lab?tab=tokens", "/users", "/audit", "/account",
];

for (const scheme of ["light", "dark"] as const) {
  test(`every page is accessible (${scheme})`, async ({ page }) => {
    test.setTimeout(180_000);
    await page.emulateMedia({ colorScheme: scheme });
    await login(page, "admin");
    const run = ((await (await page.request.get("/api/v1/runs?verdict=MISSED_RULE_FAILED")).json()) as { items: { id: string }[] }).items[0]?.id;
    const campaign = ((await (await page.request.get("/api/v1/campaigns")).json()) as { items: { id: string }[] }).items[0]?.id;
    const rule = ((await (await page.request.get("/api/v1/rules")).json()) as { id: string }[])[0]?.id;
    for (const path of [...PAGES, `/runs/${run}`, `/campaigns/${campaign}`, `/rules/${rule}`]) {
      await page.goto(path);
      await settled(page);
      await expect(page.getByRole("heading", { level: 1 }), path).toHaveCount(1);
      await expect(page.getByRole("alert"), path).toHaveCount(0);
      const result = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
      const found = result.violations.map((v) => `${path}: ${v.id}: ${v.nodes[0]?.target.join(" ")} (${v.nodes.length}) ${v.nodes[0]?.any[0]?.message ?? ""}`);
      expect.soft(found).toEqual([]);
    }
  });
}

test("no page scrolls sideways on a phone, and the menu works there", async ({ page }) => {
  test.setTimeout(120_000);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await page.getByLabel("User name").fill("admin");
  await page.getByLabel("Password").fill("correct-horse-battery-7");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  for (const path of PAGES) {
    await page.goto(path);
    await settled(page);
    expect.soft(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth), path).toBeLessThanOrEqual(0);
  }
  await expect(page.getByRole("link", { name: "Rules", exact: true })).toBeHidden();
  await page.getByRole("button", { name: "Menu" }).click();
  await page.getByRole("link", { name: "Rules", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Rules" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Reports", exact: true })).toBeHidden();
});

test("a viewer sees the evidence but no controls that change anything", async ({ page }) => {
  await login(page, "viewer");
  await expect(page.getByRole("link", { name: "Users" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Audit log" })).toHaveCount(0);
  await page.goto("/suggestions");
  await expect(page.getByRole("article").first()).toBeVisible();
  await expect(page.getByRole("button", { name: /Accept|Dismiss/ })).toHaveCount(0);
  await page.goto("/simulations/win-user-discovery");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: /Run|Record|Archive/ })).toHaveCount(0);
  await page.goto("/users");
  await expect(page.getByText("This page is for administrators")).toBeVisible();
  // Hiding a button protects nothing; the server refuses as well.
  const me = (await (await page.request.get("/api/v1/auth/me")).json()) as { csrf_token: string };
  const answer = await page.request.post("/api/v1/runs/synthetic", { headers: { "X-CSRF-Token": me.csrf_token }, data: { simulation_id: "win-user-discovery" } });
  expect(answer.status()).toBe(403);
});

test("signing in fails and succeeds visibly, and an ended session returns to the form", async ({ page }) => {
  await page.goto("/rules");
  await page.getByLabel("User name").fill("analyst");
  await page.getByLabel("Password").fill("wrong-password-1");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText(/password/i);
  await page.getByLabel("Password").fill("correct-horse-battery-7");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Rules" })).toBeVisible();
  await page.context().clearCookies();
  await page.getByRole("link", { name: "Runs", exact: true }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
});

test("loading, error and retry are shown when the server fails", async ({ page }) => {
  await login(page, "viewer");
  let fail = true;
  await page.route("**/api/v1/rules?*", (route) => (fail ? route.abort() : route.continue()));
  await page.route("**/api/v1/rules", (route) => (fail ? route.abort() : route.continue()));
  await page.getByRole("link", { name: "Rules", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("cannot be reached");
  fail = false;
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("region", { name: "Rules" })).toBeVisible();
});

test("the matrix, filters and dialogs work with the keyboard", async ({ page }) => {
  await login(page, "analyst", "/coverage");
  const cell = page.getByRole("button", { name: /T1059 Command/ });
  await cell.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("region", { name: "Coverage of the technique" })).toContainText("T1059.001");
  await expect(page).toHaveURL(/technique=T1059/);
  await page.getByRole("button", { name: "Save a snapshot" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.goto("/telemetry");
  await page.getByRole("tab", { name: "Sources" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "Events" })).toBeFocused();
  await expect(page.getByRole("region", { name: "Events" })).toBeVisible();
});
