import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

test('dashboard renders live evidence without console errors', async ({ page }) => {
  const browserErrors: string[] = [];
  page.on('console', (message) => {
    if (message.type() === 'error') browserErrors.push(message.text());
  });
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Your network, resolved.' })).toBeVisible();
  await expect(page.getByRole('button', { name: /Active assets/ })).toBeVisible();
  if ((page.viewportSize()?.width ?? 0) <= 740) {
    await expect(page.locator('.overview-mobile-network')).toBeVisible();
  } else {
    await expect(page.getByLabel('Observed endpoint traffic graph')).toBeVisible();
    await expect(page.locator('.field-node').first()).toBeVisible();
  }
  expect(browserErrors).toEqual([]);
});

test('asset inventory filters, sorts, selects, and cross-navigates', async ({ page }) => {
  await page.goto('/#assets');
  await expect(page.getByRole('heading', { name: 'Asset inventory' })).toBeVisible();
  await expect(page.locator('.inventory-row').first()).toBeVisible();
  await page.getByRole('button', { name: /Filters/ }).click();
  await page.getByLabel('Identity confidence').selectOption('high');
  await expect(page.getByRole('button', { name: /Confidence: high/ })).toBeVisible();
  await page.getByLabel('Identity confidence').selectOption('all');
  await page.getByLabel('Sort assets').selectOption('confidence');

  const search = page.getByRole('textbox', { name: 'Search assets' });
  await search.fill('workstation-01.local');
  const evidenceBackedRow = page
    .locator('.inventory-row')
    .filter({ hasText: 'workstation-01.local' });
  await expect(evidenceBackedRow).toBeVisible();
  await evidenceBackedRow.press('Enter');
  const drawer = page.getByRole('dialog');
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText('Confidence and evidence')).toBeVisible();
  await expect(
    drawer.getByText(/Identity confidence describes attribution evidence/),
  ).toBeVisible();
  await drawer.getByRole('button', { name: 'View in Network Field' }).click();
  await expect(page.getByRole('heading', { name: 'Network Field' })).toBeVisible();
  await expect(page.getByRole('button', { name: /Related asset/ })).toBeVisible();
  await expect(page).toHaveURL(/#flows\?asset=/);
});

test('asset drawer supports keyboard open and escape close', async ({ page }) => {
  await page.goto('/#assets');
  const firstRow = page.locator('.inventory-row').first();
  await expect(firstRow).toBeVisible();
  await firstRow.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toBeHidden();
});

test('coverage language and global search remain keyboard accessible', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByRole('heading', { name: /Coverage:/ }).first()).toBeVisible();

  const searchButton = page.getByRole('button', { name: /Search assets, domains/ });
  await searchButton.click();
  const dialog = page.getByRole('dialog', { name: 'Find retained evidence' });
  await expect(dialog).toBeVisible();
  await expect(
    dialog.getByRole('combobox', { name: 'Search all Overwatch evidence' }),
  ).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(searchButton).toBeFocused();
});

test('intelligence, sensor, and privacy surfaces are first-class routes', async ({ page }) => {
  await page.goto('/#investigations');
  await expect(page.getByRole('heading', { name: 'Investigations' })).toBeVisible();

  await page.goto('/#sensors');
  await expect(page.getByRole('heading', { name: 'Sensors' })).toBeVisible();
  await expect(page.getByRole('heading', { name: /Coverage:/ }).first()).toBeVisible();

  await page.goto('/#privacy');
  await expect(page.getByRole('heading', { name: 'Privacy' })).toBeVisible();
  await expect(
    page.getByText(/Overwatch can classify observed endpoints and domains/),
  ).toBeVisible();
});

test('Network Field separates filters and keeps graph/list state coherent', async ({ page }) => {
  await page.goto('/#flows');
  await expect(page.getByRole('heading', { name: 'Network Field' })).toBeVisible();
  if ((page.viewportSize()?.width ?? 0) <= 740) {
    await expect(page.getByText('Graph condensed at this width')).toBeVisible();
  } else {
    await expect(page.locator('.field-node').first()).toBeVisible();
  }

  const external = page.getByRole('button', { name: 'External', exact: true });
  const tcp = page.getByRole('button', { name: 'TCP', exact: true });
  const udp = page.getByRole('button', { name: 'UDP', exact: true });
  await external.click();
  await tcp.click();
  await udp.click();
  await expect(external).toHaveAttribute('aria-pressed', 'true');
  await expect(tcp).toHaveAttribute('aria-pressed', 'true');
  await expect(udp).toHaveAttribute('aria-pressed', 'true');

  await page.getByRole('button', { name: 'Pause view' }).click();
  await expect(page.getByText('View paused')).toBeVisible();
  await page.getByRole('button', { name: 'Resume live view' }).click();
  await expect(page.getByText('Live view')).toBeVisible();

  await page.getByRole('button', { name: 'List', exact: true }).click();
  await expect(page.getByRole('table', { name: 'All matching conversations' })).toBeVisible();
  await expect(page.getByRole('button', { name: /Ad-tech traffic/ })).toContainText('1 flows');
  await expect(page.getByRole('button', { name: /Messaging services/ })).toContainText('1 flows');
  await page.getByRole('button', { name: /Messaging services/ }).click();
  await expect(page.getByRole('button', { name: /Traffic: messaging/ })).toBeVisible();
  await expect(page.getByText('iMessage', { exact: true }).first()).toBeVisible();
  await page.getByRole('button', { name: /Traffic: messaging/ }).click();
  const firstConversation = page.locator('.conversation-row-main').first();
  await expect(firstConversation).toBeVisible();
  await firstConversation.click();
  await expect(page.locator('.conversation-row-detail')).toBeVisible();
});

test('Network Field classifies multicast and supports node and edge inspection', async ({
  page,
}) => {
  test.skip((page.viewportSize()?.width ?? 0) <= 740, 'Graph uses the intentional list fallback');
  await page.goto('/#flows');
  await expect(page.locator('.field-node').first()).toBeVisible();
  await expect(page.locator('.field-node.multicast').first()).toBeVisible();

  const remoteNode = page.locator('.field-node.external').first();
  await remoteNode.click();
  await expect(page.getByRole('article', { name: 'Selected endpoint detail' })).toBeVisible();
  await expect(page.getByText(/IP geography is approximate/)).toBeVisible();

  const firstEdge = page.locator('.edge-hit').first();
  await firstEdge.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('article', { name: 'Selected conversation detail' })).toBeVisible();
  await expect(page.getByText(/does not imply that traffic passed through/)).toBeVisible();
});

test('critical investigation states meet automated accessibility checks', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  const violations: { route: string; rule: string; target: string }[] = [];
  for (const route of [
    '/',
    '/#investigations',
    '/#assets',
    '/#flows',
    '/#alerts',
    '/#scans',
    '/#sensors',
    '/#privacy',
    '/#settings',
  ]) {
    await page.goto(route);
    await expect(page.locator('main h1').first()).toBeVisible();
    await waitForOperationalContent(page, route);
    const results = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    for (const violation of results.violations) {
      for (const node of violation.nodes) {
        violations.push({ route, rule: violation.id, target: node.target.join(' > ') });
      }
    }
  }
  expect(violations).toEqual([]);
});

test('readiness guidance and thorough discovery intent remain explicit', async ({ page }) => {
  await page.goto('/#settings');
  await expect(page.getByRole('heading', { name: 'Bring the network into focus' })).toBeVisible();
  await expect(page.getByText('Payload retention enforced off')).toBeVisible();
  await page.goto('/#scans');
  await page.getByLabel('Inspection profile').selectOption('thorough');
  await expect(page.getByText('Broader authorized inspection')).toBeVisible();
  await expect(page.getByText('Public scanning denied by default')).toBeVisible();
});

test('supported desktop widths do not clip page actions or overflow', async ({
  page,
}, testInfo) => {
  test.skip(testInfo.project.name !== 'chromium-desktop', 'Desktop responsive matrix');
  for (const viewport of [
    { width: 1280, height: 800 },
    { width: 1440, height: 900 },
    { width: 1600, height: 1000 },
    { width: 1728, height: 1117 },
    { width: 1920, height: 1080 },
  ]) {
    await page.setViewportSize(viewport);
    for (const route of ['/#assets', '/#flows']) {
      await page.goto(route);
      await waitForOperationalContent(page, route);
      const dimensions = await page.evaluate<{ viewport: number; scroll: number }>(
        '({ viewport: document.documentElement.clientWidth, scroll: document.documentElement.scrollWidth })',
      );
      expect(dimensions.scroll, `${route} at ${String(viewport.width)}px`).toBeLessThanOrEqual(
        dimensions.viewport,
      );
      await expect(page.locator('.toolbar-actions, .view-switcher').first()).toBeVisible();
    }
  }
});

test('visual evidence set covers operational workflows', async ({ page }, testInfo) => {
  test.skip(testInfo.project.name !== 'chromium-desktop', 'One canonical screenshot set');
  await page.emulateMedia({ reducedMotion: 'reduce' });

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/#assets');
  await expect(page.locator('.inventory-row').first()).toBeVisible();
  await page.screenshot({
    path: '../output/playwright/asset-inventory-default-1440x900.png',
    fullPage: true,
  });

  await page.getByRole('button', { name: /Filters/ }).click();
  await page.getByLabel('Identity confidence').selectOption('high');
  await page.getByLabel('IP family').selectOption('ipv4');
  await page.screenshot({
    path: '../output/playwright/asset-inventory-filters-1440x900.png',
    fullPage: true,
  });

  await page.locator('.inventory-row').first().press('Enter');
  const assetDetail = page.getByRole('dialog');
  await expect(assetDetail).toBeVisible();
  await expect(assetDetail.getByText('Confidence and evidence')).toBeVisible();
  await page.screenshot({
    path: '../output/playwright/asset-detail-inspector-1440x900.png',
  });

  await page.setViewportSize({ width: 1600, height: 1000 });
  await page.goto('/#flows');
  await expect(page.locator('.field-node').first()).toBeVisible();
  await page.screenshot({
    path: '../output/playwright/network-field-default-1600x1000.png',
    fullPage: true,
  });

  await page.locator('.field-node.external').first().click();
  await expect(page.getByRole('article', { name: 'Selected endpoint detail' })).toBeVisible();
  await page.screenshot({
    path: '../output/playwright/network-endpoint-selected-1600x1000.png',
    fullPage: true,
  });

  await page.locator('.edge-hit').first().focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('article', { name: 'Selected conversation detail' })).toBeVisible();
  await page.screenshot({
    path: '../output/playwright/network-conversation-selected-1600x1000.png',
    fullPage: true,
  });

  await page.getByRole('button', { name: 'List', exact: true }).click();
  await expect(page.getByRole('table', { name: 'All matching conversations' })).toBeVisible();
  await page.screenshot({
    path: '../output/playwright/network-conversation-list-1600x1000.png',
    fullPage: true,
  });

  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/#flows');
  await page.getByRole('button', { name: 'Graph', exact: true }).click();
  await expect(page.getByText('Graph condensed at this width')).toBeVisible();
  await page.screenshot({
    path: '../output/playwright/network-narrow-fallback-390x844.png',
    fullPage: true,
  });

  await page.goto('/');
  await expect(page.locator('.overview-mobile-network')).toBeVisible();
  await page.screenshot({
    path: '../output/playwright/overview-mobile-390x844.png',
    fullPage: true,
  });

  await page.goto('/#assets');
  await expect(page.locator('.inventory-row').first()).toBeVisible();
  await page.screenshot({
    path: '../output/playwright/asset-inventory-mobile-390x844.png',
    fullPage: true,
  });
});

async function waitForOperationalContent(page: Page, route: string) {
  if (route.includes('assets')) await expect(page.locator('.inventory-row').first()).toBeVisible();
  if (route.includes('flows') && (page.viewportSize()?.width ?? 0) <= 740) {
    await expect(page.getByText('Graph condensed at this width')).toBeVisible();
  } else if (route === '/' && (page.viewportSize()?.width ?? 0) <= 740) {
    await expect(page.locator('.overview-mobile-network')).toBeVisible();
  } else if (route.includes('flows') || route === '/') {
    await expect(page.locator('.field-node').first()).toBeVisible();
  }
}
