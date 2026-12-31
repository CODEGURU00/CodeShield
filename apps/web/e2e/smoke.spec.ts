import path from "node:path";
import { expect, test } from "@playwright/test";

test("full user flow: register -> org -> project -> ZIP import -> dashboard & reports", async ({ page }) => {
  const unique = `${Date.now()}-${Math.floor(Math.random() * 10000)}`;
  const email = `e2e-${unique}@example.com`;
  const password = "Strong-E2E-Password-9!";

  await page.goto("/register");
  await page.getByLabel("Full name").fill("E2E Tester");
  await page.getByLabel("Work email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Create account" }).click();

  await expect(page.getByText("Create your first organization")).toBeVisible();
  await page.getByLabel("Organization name").fill(`E2E Org ${unique}`);
  await page.getByRole("button", { name: "Create organization" }).click();

  await expect(page.getByRole("heading", { name: "Security Overview" })).toBeVisible();
  await expect(page.getByText("No security data yet")).toBeVisible();

  await page.getByRole("link", { name: "Projects" }).first().click();
  await page.getByLabel("Project name").fill("E2E Demo Project");
  await page.getByRole("button", { name: "Create" }).click();
  await expect(page.getByText("E2E Demo Project").first()).toBeVisible();

  await page.getByRole("link", { name: "Repositories" }).first().click();
  const fixturePath = path.resolve(__dirname, "../../../.local/fixtures/vulnerable-demo.zip");
  await page.getByLabel("Repository name").fill("demo-repo");
  await page.getByLabel(/Repository ZIP/).setInputFiles(fixturePath);
  await page.getByRole("button", { name: /Upload & Import/i }).click();
  await expect(page.getByText(/Imported "demo-repo"/)).toBeVisible();

  // Trigger real scan and wait for completion page
  await page.getByRole("button", { name: "Scan", exact: true }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]+/);
  await expect(page.getByRole("heading", { name: "demo-repo" })).toBeVisible();

  // Do not treat a queued scan as a successful end-to-end run. Wait until the
  // worker has finished and the API has returned persisted findings.
  await expect(page.getByText("Completed", { exact: true })).toBeVisible({ timeout: 90_000 });
  await expect(page.locator('tbody a[href^="/findings/"]').first()).toBeVisible();

  // Analyst page shows honest deterministic mode notice
  await page.getByRole("link", { name: "AI Analyst" }).first().click();
  await expect(page.getByRole("heading", { name: "AI Security Analyst" })).toBeVisible();
  await expect(page.getByText(/Deterministic/i).first()).toBeVisible();
});
