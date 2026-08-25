import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  outputDir: '../output/playwright/test-results',
  fullyParallel: false,
  retries: 0,
  reporter: [['list'], ['html', { outputFolder: '../output/playwright/report', open: 'never' }]],
  use: {
    baseURL: 'https://127.0.0.1:7843',
    ignoreHTTPSErrors: true,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  webServer: {
    command:
      "cd .. && OVERWATCH_DATABASE_URL='postgres://overwatch@127.0.0.1:54329/overwatch?sslmode=disable&search_path=overwatch_e2e' OVERWATCH_LISTEN_ADDRESS=127.0.0.1:7843 OVERWATCH_PUBLIC_BASE_URL=https://127.0.0.1:7843 go run -tags e2e ./cmd/overwatch-e2e",
    url: 'https://127.0.0.1:7843/healthz',
    ignoreHTTPSErrors: true,
    reuseExistingServer: false,
    timeout: 120_000,
  },
  projects: [
    {
      name: 'chromium-desktop',
      use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 1000 } },
    },
    { name: 'chromium-mobile', use: { ...devices['Pixel 7'] } },
  ],
});
