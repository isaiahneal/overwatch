import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('dashboard renders live evidence without console errors', async ({ page }, testInfo) => {
  const browserErrors: string[] = [];
  page.on('console', (message) => {
    if (message.type() === 'error') browserErrors.push(message.text());
  });
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Your network, resolved.' })).toBeVisible();
  await expect(page.getByRole('button', { name: /Active assets/ })).toBeVisible();
  await expect(page.getByLabel('Observed endpoint traffic graph')).toBeVisible();
  await expect(page.getByLabel('Selected traffic trace')).toBeVisible();
  await page.waitForTimeout(450);
  await page.screenshot({
    path: `../output/playwright/${testInfo.project.name}-overview.png`,
    fullPage: true,
  });
  expect(browserErrors).toEqual([]);
});

test('asset inventory opens evidence-backed detail', async ({ page }) => {
  await page.goto('/#assets');
  await expect(page.getByRole('heading', { name: 'Asset inventory' })).toBeVisible();
  await page.getByRole('button', { name: 'Filters' }).click();
  await expect(page.getByLabel('Device type')).toBeVisible();
  await page.getByLabel('Identity confidence').selectOption('high');
  await page.getByLabel('Observed services only').check();
  await page.getByRole('button', { name: 'IP first' }).click();
  await expect(page.getByRole('button', { name: 'MAC first' })).toHaveAttribute(
    'aria-pressed',
    'true',
  );
  await page.getByRole('button', { name: 'Reset' }).click();
  const evidenceBackedRow = page.getByRole('row', { name: /isaiah-mbp\.local/ });
  await expect(evidenceBackedRow).toBeVisible();
  await evidenceBackedRow.click();
  await expect(page.getByRole('complementary', { name: 'Asset detail' })).toBeVisible();
  await expect(page.getByText('Identity evidence')).toBeVisible();
  await expect(page.getByText(/Stable link-layer address/)).toBeVisible();
});

test('critical pages meet automated accessibility checks', async ({ page }) => {
  for (const route of ['/', '/#assets', '/#flows', '/#signals', '/#scans', '/#settings']) {
    await page.goto(route);
    await expect(page.locator('main h1').first()).toBeVisible();
    await page.waitForTimeout(450);
    const results = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    expect(results.violations, route).toEqual([]);
  }
});

test('readiness guidance and thorough discovery intent are explicit', async ({ page }) => {
  await page.goto('/#settings');
  await expect(page.getByRole('heading', { name: 'Bring the network into focus' })).toBeVisible();
  await expect(page.getByText('Payload retention enforced off')).toBeVisible();
  await page.goto('/#scans');
  await page.getByLabel('Inspection profile').selectOption('thorough');
  await expect(page.getByText('Broader authorized inspection')).toBeVisible();
  await expect(page.getByText('Public scanning denied by default')).toBeVisible();
});

test('flow filters and endpoint trace details are functional', async ({ page }) => {
  await page.goto('/#flows');
  await expect(page.getByRole('heading', { name: 'Endpoint traces' })).toBeVisible();
  await page.getByRole('button', { name: 'external', exact: true }).click();
  const firstFlow = page.locator('.flow-row-main').first();
  await expect(firstFlow).toBeVisible();
  await firstFlow.click();
  await expect(page.getByText(/Endpoint-to-endpoint metadata/)).toBeVisible();
  await expect(page.getByText(/Geographic locations are approximate/)).toBeVisible();
});
