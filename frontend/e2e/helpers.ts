import { expect, type Page, test as base } from "@playwright/test";

/** Every test fails on a script error or a content-security-policy violation. */
export const test = base.extend<{ problems: string[] }>({
  problems: [
    async ({ page }, use) => {
      const problems: string[] = [];
      page.on("pageerror", (e) => problems.push(`script error: ${e.message}`));
      page.on("console", (m) => {
        // The browser logs every refused request; tests provoke some on purpose.
        if (m.type() === "error" && !m.text().startsWith("Failed to load resource")) problems.push(m.text());
      });
      await use(problems);
      expect(problems).toEqual([]);
    },
    { auto: true },
  ],
});
export { expect };

export async function login(page: Page, role: "admin" | "analyst" | "viewer", path = "/"): Promise<void> {
  await page.goto(path);
  await page.getByLabel("User name").fill(role);
  await page.getByLabel("Password").fill("correct-horse-battery-7");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
}

export async function settled(page: Page): Promise<void> {
  await page.waitForLoadState("networkidle");
  await expect(page.locator(".loading")).toHaveCount(0);
}
