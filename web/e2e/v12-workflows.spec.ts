import { expect, test } from '@playwright/test';

const jsonHeaders = { 'content-type': 'application/json' };

test('operator login gates protected data and logout returns to the lock screen', async ({
  page,
}) => {
  let authenticated = false;
  const csrfToken = 'browser-csrf-fixture';
  const protectedRequests: string[] = [];
  let logoutCSRF = '';

  page.on('request', (request) => {
    const path = requestPath(request.url());
    if (path === '/api/v1/events/stream' || path === '/api/v1/summary') {
      protectedRequests.push(path);
    }
  });
  await page.route('**/api/v1/auth/session', async (route) => {
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify(
        authenticated
          ? {
              enabled: true,
              authenticated: true,
              actor: 'browser-operator',
              expires_at: '2030-01-01T00:00:00Z',
              csrf_token: csrfToken,
            }
          : { enabled: true, authenticated: false },
      ),
    });
  });
  await page.route('**/api/v1/auth/login', async (route) => {
    expect(route.request().postDataJSON()).toEqual({ password: 'correct browser password' });
    authenticated = true;
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify({
        enabled: true,
        authenticated: true,
        actor: 'browser-operator',
        expires_at: '2030-01-01T00:00:00Z',
        csrf_token: csrfToken,
      }),
    });
  });
  await page.route('**/api/v1/auth/logout', async (route) => {
    logoutCSRF = route.request().headers()['x-csrf-token'] ?? '';
    authenticated = false;
    await route.fulfill({ status: 204 });
  });

  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Unlock your console.' })).toBeVisible();
  expect(protectedRequests).toEqual([]);

  await page.getByLabel('Operator password').fill('correct browser password');
  await page.getByRole('button', { name: 'Open console' }).click();
  await expect(page.getByRole('heading', { name: 'Your network, resolved.' })).toBeVisible();
  await expect.poll(() => protectedRequests.includes('/api/v1/events/stream')).toBe(true);

  const logout = page.getByRole('button', { name: 'Log out' });
  if ((page.viewportSize()?.width ?? 0) <= 820) {
    await page.getByRole('button', { name: 'Open navigation' }).click();
    await logout.press('Enter');
  } else {
    await logout.click();
  }
  await expect(page.getByRole('heading', { name: 'Unlock your console.' })).toBeVisible();
  expect(logoutCSRF).toBe(csrfToken);
  expect(await page.evaluate<number>('window.localStorage.length')).toBe(0);
});

test('investigation detail explains score and evidence through every lifecycle action', async ({
  page,
}) => {
  const primaryAssetID = 'asset-investigation-route-fixture';
  const evidenceRequests: string[] = [];
  await page.route('**/api/v1/investigations/*/evidence?*', async (route) => {
    const url = route.request().url();
    evidenceRequests.push(url);
    const older = queryValue(url, 'cursor') === 'browser-investigation-older';
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify({
        items: Array.from({ length: 100 }, (_, index) => ({
          id: `${older ? 'evidence-browser-older' : 'evidence-browser-newer'}-${String(index)}`,
          type: 'detection',
          resource_id: `${older ? 'older-detection' : 'newer-detection'}-${String(index)}`,
          summary:
            older && index === 0
              ? 'Older evidence loaded only after the operator requests it.'
              : `${older ? 'Older' : 'Newest'} bounded evidence row ${String(index + 1)}.`,
          confidence: 0.9,
          source: 'browser-fixture',
          metadata: {},
          observed_at: older ? '2026-08-24T10:00:00Z' : '2026-08-25T10:00:00Z',
        })),
        next_cursor: older ? undefined : 'browser-investigation-older',
      }),
    });
  });
  await page.route('**/api/v1/investigations/*', async (route) => {
    const path = requestPath(route.request().url());
    if (route.request().method() !== 'GET' || !/^\/api\/v1\/investigations\/[^/]+$/.test(path)) {
      await route.fallback();
      return;
    }
    const response = await route.fetch();
    const body = (await response.json()) as Record<string, unknown>;
    await route.fulfill({
      response,
      body: JSON.stringify({
        ...body,
        primary_asset_id: primaryAssetID,
        primary_asset_name: 'Investigation route fixture asset',
      }),
    });
  });
  await page.route(`**/api/v1/assets/${primaryAssetID}`, async (route) => {
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify({
        id: primaryAssetID,
        display_name: 'Investigation route fixture asset',
        device_type: 'server',
        role: 'server',
        this_device: false,
        identity_confidence: 0.9,
        confidence_reason: 'Deterministic route regression fixture',
        identity_evidence: [],
        first_seen: '2026-08-25T09:00:00Z',
        last_seen: '2026-08-25T10:00:00Z',
        macs: [],
        ips: ['192.168.77.42'],
        hostnames: ['investigation-route-fixture.local'],
        services: [],
        tags: [],
      }),
    });
  });
  await page.route(`**/api/v1/assets/${primaryAssetID}/timeline?*`, async (route) => {
    await route.fulfill({ headers: jsonHeaders, body: JSON.stringify({ items: [] }) });
  });
  const detailResponse = page.waitForResponse((response) => {
    const path = requestPath(response.url());
    return response.request().method() === 'GET' && /^\/api\/v1\/investigations\/[^/]+$/.test(path);
  });

  await page.goto('/#investigations');
  const response = await detailResponse;
  expect(response.ok()).toBe(true);
  const fixture = (await response.json()) as InvestigationFixture;
  expect(fixture.score_breakdown.length).toBeGreaterThan(0);
  expect(fixture.supporting_evidence.length).toBeGreaterThan(0);

  const actions: string[] = [];
  await page.route('**/api/v1/investigations/*/*', async (route) => {
    if (route.request().method() !== 'POST') {
      await route.fallback();
      return;
    }
    const action = requestPath(route.request().url()).split('/').at(-1) ?? '';
    const nextStatus: Record<string, string> = {
      acknowledge: 'acknowledged',
      resolve: 'resolved',
      reopen: 'open',
    };
    actions.push(action);
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify({ ...fixture, status: nextStatus[action] }),
    });
  });

  await expect(page.locator('.investigation-list > button').first()).toBeVisible();
  const detail = page.getByRole('article', { name: 'Investigation detail' });
  await expect(detail).toBeVisible();
  await expect(detail.getByLabel(/Risk score \d+ out of 100/)).toBeVisible();
  await expect(detail.getByRole('heading', { name: 'Score breakdown' })).toBeVisible();
  await expect(detail.locator('.score-breakdown article').first()).toBeVisible();
  await expect(detail.locator('.evidence-timeline-item').first()).toBeVisible();
  await expect(detail.locator('.evidence-timeline-item')).toHaveCount(100);
  await detail.getByRole('button', { name: 'Load older evidence' }).click();
  await expect(
    detail.getByText('Older evidence loaded only after the operator requests it.'),
  ).toBeVisible();
  await expect(detail.locator('.evidence-timeline-item')).toHaveCount(100);
  await expect(detail.getByText(/Page 2 · at most 100 records rendered/)).toBeVisible();
  expect(evidenceRequests).toHaveLength(2);
  await expect(detail.getByRole('heading', { name: 'Recommended actions' })).toBeVisible();

  await detail.getByRole('button', { name: 'Acknowledge' }).click();
  await expect(detail.locator('.status-pill')).toHaveText('acknowledged');
  await detail.getByRole('button', { name: 'Resolve' }).click();
  await expect(detail.locator('.status-pill')).toHaveText('resolved');
  await expect(detail.getByRole('button', { name: 'Reopen' })).toBeVisible();
  await detail.getByRole('button', { name: 'Reopen' }).click();
  await expect(detail.locator('.status-pill')).toHaveText('open');
  expect(actions).toEqual(['acknowledge', 'resolve', 'reopen']);

  expect(fixture.primary_asset_id).toBe(primaryAssetID);
  await detail
    .locator('.investigation-context > div')
    .first()
    .getByRole('button', { name: 'Open' })
    .click();
  await expect(page).toHaveURL(
    new RegExp(`#assets\\?id=${encodeURIComponent(fixture.primary_asset_id ?? '')}$`),
  );
  await expect(page.getByRole('dialog')).toContainText('Deterministic route regression fixture');
});

test('asset detail pages through persisted history and saves an audited role edit', async ({
  page,
}) => {
  const timelineRequests: string[] = [];
  await page.route('**/api/v1/assets/*/timeline?*', async (route) => {
    const url = route.request().url();
    timelineRequests.push(url);
    if (queryValue(url, 'cursor') === 'browser-older-page') {
      await route.fulfill({
        headers: jsonHeaders,
        body: JSON.stringify({
          items: [
            {
              id: 'timeline-browser-older',
              type: 'role-change',
              title: 'Older fixture role context',
              summary: 'A bounded second page proves older evidence is loaded on demand.',
              occurred_at: '2026-08-20T12:00:00Z',
              confidence: 1,
              source: 'browser-fixture',
            },
          ],
        }),
      });
      return;
    }
    const response = await route.fetch();
    const body = (await response.json()) as { items: unknown[] };
    await route.fulfill({
      headers: jsonHeaders,
      status: response.status(),
      body: JSON.stringify({ ...body, next_cursor: 'browser-older-page' }),
    });
  });

  await page.goto('/#assets');
  const assetResponse = page.waitForResponse((response) => {
    const path = requestPath(response.url());
    return response.request().method() === 'GET' && /^\/api\/v1\/assets\/[^/]+$/.test(path);
  });
  const row = page.locator('.inventory-row').filter({ hasText: 'workstation-01.local' });
  await expect(row).toBeVisible();
  await row.press('Enter');
  const asset = (await (await assetResponse).json()) as AssetFixture;
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByText('Persisted asset timeline')).toBeVisible();
  await expect(dialog.locator('.asset-timeline-list article').first()).toBeVisible();
  await dialog.getByRole('button', { name: 'Load earlier evidence' }).click();
  await expect(dialog.getByText('Older fixture role context')).toBeVisible();

  const allTimelineResponse = page.waitForResponse((response) => {
    return (
      requestPath(response.url()).endsWith('/timeline') &&
      queryValue(response.url(), 'from') === '' &&
      queryValue(response.url(), 'cursor') === ''
    );
  });
  await dialog.getByLabel('Timeline range').selectOption('all');
  expect((await allTimelineResponse).ok()).toBe(true);
  expect(timelineRequests.every((request) => queryValue(request, 'limit') === '25')).toBe(true);

  const nextRole = asset.role === 'server' ? 'workstation' : 'server';
  let roleBody: Record<string, unknown> | undefined;
  await page.route('**/api/v1/assets/*/role', async (route) => {
    roleBody = route.request().postDataJSON() as Record<string, unknown>;
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify({ ...asset, role: nextRole }),
    });
  });
  const roleEditor = dialog.locator('.asset-role-editor');
  const roleSelect = roleEditor.locator('select');
  await roleSelect.selectOption(nextRole);
  await roleEditor.locator('input').fill('Confirmed home-lab server role');
  const roleResponse = page.waitForResponse((response) => {
    return response.request().method() === 'PATCH' && requestPath(response.url()).endsWith('/role');
  });
  const refreshedTimeline = page.waitForResponse((response) => {
    return (
      requestPath(response.url()).endsWith('/timeline') &&
      queryValue(response.url(), 'from') === '' &&
      queryValue(response.url(), 'cursor') === ''
    );
  });
  await dialog.getByRole('button', { name: 'Save role' }).click();
  expect((await roleResponse).ok()).toBe(true);
  expect((await refreshedTimeline).ok()).toBe(true);
  await expect(roleSelect).toHaveValue(nextRole);
  expect(roleBody).toEqual({ role: nextRole, reason: 'Confirmed home-lab server role' });
});

test('scan detail renders normalized differences and preserves the underlying findings message', async ({
  page,
}) => {
  const currentScan = {
    id: 'scan-current',
    sensor_id: 'sensor-browser-test',
    initiator: 'browser-operator',
    profile: 'routine',
    authorized_scope: '192.168.50.0/24',
    actual_targets: ['192.168.50.0/24'],
    exclusions: [],
    scanner_version: 'Nmap 7.95',
    scanner_backend: 'nmap',
    status: 'completed',
    started_at: '2026-08-25T02:00:00Z',
    finished_at: '2026-08-25T02:01:00Z',
    target_count: 1,
    batch_count: 1,
    discovered_assets: 3,
    warnings: [],
    errors: [],
    effective_options: {},
  };
  await page.route('**/api/v1/scans?limit=100', async (route) => {
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify({
        items: [currentScan],
      }),
    });
  });
  await page.route('**/api/v1/scans/scan-current', async (route) => {
    await route.fulfill({ headers: jsonHeaders, body: JSON.stringify(currentScan) });
  });
  await page.route('**/api/v1/scans/scan-current/diff', async (route) => {
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify({
        scan_id: 'scan-current',
        previous_scan_id: 'scan-previous',
        items: [
          {
            id: 'diff-new-host',
            type: 'new-host',
            address: '192.168.50.88',
            summary: 'New host answered discovery probes',
            before: null,
            after: { state: 'up' },
            observed_at: '2026-08-25T02:01:00Z',
          },
          {
            id: 'diff-service',
            type: 'service-changed',
            address: '192.168.50.40:22',
            summary: 'SSH service version changed',
            before: { version: '9.8' },
            after: { version: '9.9' },
            observed_at: '2026-08-25T02:01:00Z',
          },
        ],
      }),
    });
  });

  await page.goto('/#scans');
  await expect(page.getByText('192.168.50.0/24', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'View changes' }).click();
  const diff = page.getByRole('region', { name: 'Changes since previous scan' });
  await expect(diff).toBeVisible();
  await expect(diff.getByRole('heading', { name: /New host/ })).toBeVisible();
  await expect(diff.getByRole('heading', { name: /Service changed/ })).toBeVisible();
  await expect(diff.getByText('New host answered discovery probes')).toBeVisible();
  await expect(diff.getByText('SSH service version changed')).toBeVisible();
  await expect(diff.getByText(/Underlying normalized findings remain retained/)).toBeVisible();
  await expect(page).toHaveURL(/#scans\?id=scan-current/);
});

test('suppression creation exposes expiration and confirms broad permanent scopes', async ({
  page,
}) => {
  const createdBodies: Array<Record<string, unknown>> = [];
  const suppressions: Array<Record<string, unknown>> = [
    {
      id: 'suppression-expired',
      scope: 'registrable-domain',
      match_value: 'retired.example',
      reason: 'Old temporary exception',
      actor: 'browser-operator',
      created_at: '2026-08-20T12:00:00Z',
      expires_at: '2026-08-21T12:00:00Z',
      enabled: true,
      match_count: 2,
    },
  ];
  await page.route('**/api/v1/suppressions*', async (route) => {
    const request = route.request();
    const path = requestPath(request.url());
    if (path !== '/api/v1/suppressions') {
      await route.continue();
      return;
    }
    if (request.method() === 'GET') {
      await route.fulfill({
        headers: jsonHeaders,
        body: JSON.stringify({ items: suppressions }),
      });
      return;
    }
    if (request.method() === 'POST') {
      const body = request.postDataJSON() as Record<string, unknown>;
      createdBodies.push(body);
      const created = {
        ...body,
        id: `suppression-created-${String(createdBodies.length)}`,
        actor: 'browser-operator',
        created_at: new Date().toISOString(),
        enabled: true,
        match_count: 0,
      };
      suppressions.unshift(created);
      await route.fulfill({ status: 201, headers: jsonHeaders, body: JSON.stringify(created) });
      return;
    }
    await route.continue();
  });

  await page.goto('/#settings');
  const expired = page.locator('.suppression-settings-list article').filter({
    hasText: 'retired.example',
  });
  await expect(expired.getByText('Expired', { exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'New suppression' }).click();
  let dialog = page.getByRole('dialog', { name: 'Create a scoped suppression' });
  await dialog.getByLabel('Scope').selectOption('registrable-domain');
  await dialog.getByLabel('Match value').fill('telemetry.example');
  await dialog.getByLabel('Duration').selectOption('7d');
  await dialog.getByLabel('Reason').fill('Expected television telemetry');
  await dialog.getByRole('button', { name: 'Mark expected' }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText('telemetry.example', { exact: true })).toBeVisible();
  const sevenDayExpiry = Date.parse(String(createdBodies[0]?.expires_at));
  expect(sevenDayExpiry - Date.now()).toBeGreaterThan(6.9 * 24 * 60 * 60_000);
  expect(sevenDayExpiry - Date.now()).toBeLessThan(7.1 * 24 * 60 * 60_000);

  await page.getByRole('button', { name: 'New suppression' }).click();
  dialog = page.getByRole('dialog', { name: 'Create a scoped suppression' });
  await dialog.getByLabel('Scope').selectOption('asn');
  await dialog.getByLabel('Match value').fill('AS64500');
  await dialog.getByLabel('Duration').selectOption('permanent');
  await dialog.getByLabel('Reason').fill('Expected lab transit provider');
  const createPermanent = dialog.getByRole('button', {
    name: 'Create permanent suppression',
  });
  await expect(createPermanent).toBeDisabled();
  await dialog.getByLabel(/I understand this broad permanent rule can hide future matches/).check();
  await expect(createPermanent).toBeEnabled();
  await createPermanent.click();
  await expect(dialog).toBeHidden();
  expect(createdBodies[1]).toMatchObject({ scope: 'asn', match_value: 'AS64500' });
  expect(createdBodies[1]).not.toHaveProperty('expires_at');
});

test('global search uses the bounded real index and opens a retained asset result', async ({
  page,
}) => {
  await page.goto('/');
  await page.getByRole('button', { name: /Search assets, domains/ }).click();
  const searchResponse = page.waitForResponse((response) => {
    return (
      requestPath(response.url()) === '/api/v1/search' &&
      queryValue(response.url(), 'q') === 'workstation'
    );
  });
  const input = page.getByRole('combobox', { name: 'Search all Overwatch evidence' });
  await input.fill('workstation');
  const response = await searchResponse;
  expect(response.ok()).toBe(true);
  expect(queryValue(response.url(), 'limit')).toBe('20');

  const options = page.getByRole('option');
  await expect(options.first()).toContainText('asset');
  await expect(options.first()).toHaveAttribute('aria-selected', 'true');
  await input.press('Enter');
  await expect(page.getByRole('heading', { name: 'Asset inventory' })).toBeVisible();
  await expect(page.getByRole('dialog')).toContainText('workstation-01.local');
  await expect(page).toHaveURL(/#assets\?id=/);
});

test('global search opens exact retained flow, alert, investigation, and scan ids', async ({
  page,
}) => {
  const now = '2026-08-25T12:00:00Z';
  const results = {
    flow: {
      type: 'flow',
      id: 'flow-search-retained',
      title: 'Retained flow result',
      route: '#flows?id=flow-search-retained',
      occurred_at: now,
    },
    alert: {
      type: 'alert',
      id: 'alert-search-retained',
      title: 'Retained signal result',
      route: '#alerts?id=alert-search-retained',
      occurred_at: now,
    },
    investigation: {
      type: 'investigation',
      id: 'investigation-search-retained',
      title: 'Retained investigation result',
      route: '#investigations?id=investigation-search-retained',
      occurred_at: now,
    },
    scan: {
      type: 'scan',
      id: 'scan-search-retained',
      title: 'Retained scan result',
      route: '#scans?id=scan-search-retained',
      occurred_at: now,
    },
  } as const;

  await page.route('**/api/v1/search?*', async (route) => {
    const key = queryValue(route.request().url(), 'q').replace(
      'route-',
      '',
    ) as keyof typeof results;
    const result = results[key];
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify({ items: result ? [result] : [] }),
    });
  });
  await page.route('**/api/v1/flows/flow-search-retained', async (route) => {
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify({
        id: 'flow-search-retained',
        sensor_id: 'sensor-browser-test',
        protocol: 'tcp',
        source_ip: '192.168.50.10',
        source_port: 54321,
        destination_ip: '203.0.113.9',
        destination_port: 443,
        packets_forward: 4,
        packets_reverse: 3,
        bytes_forward: 900,
        bytes_reverse: 1200,
        first_seen: now,
        last_seen: now,
        direction: 'outbound',
        initiator_ip: '192.168.50.10',
        initiator_port: 54321,
        responder_ip: '203.0.113.9',
        responder_port: 443,
        initiator_packets: 4,
        responder_packets: 3,
        initiator_bytes: 900,
        responder_bytes: 1200,
        initiator_inferred: false,
        initiator: {
          ip: '192.168.50.10',
          port: 54321,
          name: 'retained-client.local',
          device_type: 'computer',
          domains: [],
          local: true,
          this_device: false,
          geo: {
            scope: 'local',
            approximate: false,
            database_available: false,
            country_watched: false,
          },
        },
        responder: {
          ip: '203.0.113.9',
          port: 443,
          name: 'retained.example',
          device_type: 'external',
          domains: ['retained.example'],
          local: false,
          this_device: false,
          geo: {
            scope: 'external',
            approximate: true,
            database_available: false,
            country_watched: false,
          },
        },
        intelligence: [],
        partial: false,
        capture_complete: true,
        domain_attributions: [],
        domain_attribution_status: 'exact',
        domain_attribution_reason: 'The hostname was observed directly on this flow.',
        domain_attribution_candidates: 1,
        enrichment: {},
      }),
    });
  });
  await page.route('**/api/v1/alerts/alert-search-retained', async (route) => {
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify({
        id: 'alert-search-retained',
        rule_id: 'search.retained',
        title: 'Retained signal result',
        severity: 'medium',
        confidence: 0.75,
        status: 'resolved',
        why: 'This retained signal is older than the bounded open-signal list.',
        recommendation: 'Inspect the retained evidence.',
        evidence: [
          { id: 'evidence-search', source: 'fixture', summary: 'Retained', confidence: 1 },
        ],
        first_occurrence: now,
        last_occurrence: now,
        occurrence_count: 1,
      }),
    });
  });
  await page.route(
    '**/api/v1/investigations/investigation-search-retained/evidence?*',
    async (route) => {
      await route.fulfill({ headers: jsonHeaders, body: JSON.stringify({ items: [] }) });
    },
  );
  await page.route('**/api/v1/investigations/investigation-search-retained', async (route) => {
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify({
        id: 'investigation-search-retained',
        title: 'Retained investigation result',
        status: 'resolved',
        risk_score: 38,
        confidence: 0.7,
        first_seen: now,
        last_seen: now,
        occurrence_count: 1,
        correlation_key: 'search-retained',
        summary: 'Exact retained investigation detail.',
        score_breakdown: [{ factor: 'fixture', points: 38, reason: 'Search route coverage' }],
        evidence_count: 0,
        suppressed: false,
        supporting_evidence: [],
        recommended_actions: ['Review retained evidence'],
      }),
    });
  });
  await page.route('**/api/v1/scans/scan-search-retained', async (route) => {
    await route.fulfill({
      headers: jsonHeaders,
      body: JSON.stringify({
        id: 'scan-search-retained',
        sensor_id: 'sensor-browser-test',
        initiator: 'browser-operator',
        profile: 'routine',
        authorized_scope: '192.168.77.0/24',
        actual_targets: ['192.168.77.0/24'],
        exclusions: [],
        scanner_backend: 'nmap',
        scanner_version: 'Nmap fixture',
        status: 'failed',
        started_at: now,
        finished_at: now,
        target_count: 1,
        batch_count: 1,
        discovered_assets: 0,
        warnings: [],
        errors: ['Retained fixture failure'],
        effective_options: {},
      }),
    });
  });

  for (const resource of ['flow', 'alert', 'investigation', 'scan'] as const) {
    await page.goto('/');
    await page.getByRole('button', { name: /Search assets, domains/ }).click();
    const input = page.getByRole('combobox', { name: 'Search all Overwatch evidence' });
    await input.fill(`route-${resource}`);
    await page.getByRole('option', { name: new RegExp(results[resource].title) }).click();
    await expect(page).toHaveURL(
      new RegExp(
        `#${resource === 'flow' ? 'flows' : resource === 'alert' ? 'alerts' : resource === 'scan' ? 'scans' : 'investigations'}\\?id=${results[resource].id}`,
      ),
    );
    await expect(page.locator('.asset-drawer')).toHaveCount(0);
  }

  await page.goto('/#flows?id=flow-search-retained');
  if ((page.viewportSize()?.width ?? 0) <= 740) {
    await expect(page.locator('.conversation-row-detail')).toContainText('retained.example');
  } else {
    await expect(page.getByRole('article', { name: 'Selected conversation detail' })).toContainText(
      'retained.example',
    );
  }
  await page.goto('/#alerts?id=alert-search-retained');
  await expect(page.locator('.alert-card.selected')).toContainText('Retained signal result');
  await page.goto('/#investigations?id=investigation-search-retained');
  await expect(page.getByRole('article', { name: 'Investigation detail' })).toContainText(
    'Retained investigation result',
  );
  await page.goto('/#scans?id=scan-search-retained');
  await expect(
    page.locator('.scan-history-item').filter({ hasText: '192.168.77.0/24' }),
  ).toBeVisible();
  await page.goto('/#alerts?inspect=asset-looking-stale-parameter');
  await expect(page.getByRole('heading', { name: 'Signals' })).toBeVisible();
  await expect(page.locator('.asset-drawer')).toHaveCount(0);
});

interface InvestigationFixture {
  id: string;
  status: string;
  primary_asset_id?: string;
  score_breakdown: unknown[];
  supporting_evidence: unknown[];
  [key: string]: unknown;
}

interface AssetFixture {
  id: string;
  role: string;
  [key: string]: unknown;
}

function requestPath(value: string): string {
  const withoutOrigin = value.replace(/^https?:\/\/[^/]+/, '');
  return withoutOrigin.split('?')[0] ?? '';
}

function queryValue(value: string, key: string): string {
  const query = value.split('?')[1]?.split('#')[0] ?? '';
  for (const pair of query.split('&')) {
    const [rawKey = '', rawValue = ''] = pair.split('=');
    if (decodeURIComponent(rawKey) === key) {
      return decodeURIComponent(rawValue.replaceAll('+', ' '));
    }
  }
  return '';
}
