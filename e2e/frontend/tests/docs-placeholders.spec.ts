import { expect, test } from './support/account'
import { baseDomain, localTLS } from './connectivity/environment'

// The docs fill in the signed-in visitor's login server and tailnet name
// from the console.

const docsURL = `https://${baseDomain}`

test.describe('docs placeholders', () => {
  test('show the signed-in visitor their own values', async ({ page, account }) => {
    const dns = await page.request.get('/api/dns')
    expect(dns.ok()).toBeTruthy()
    const tailnetName = (await dns.json()).dns.baseDomain as string

    const loginServer = `https://${account.org}.${baseDomain}`

    // Exact text: the placeholder must be replaced, not kept next to the value.
    await page.goto(`${docsURL}/docs/connect/`)
    await expect(page.locator('pre').filter({ hasText: 'tailscale up' }).first()).toHaveText(
      `tailscale up --login-server=${loginServer}`,
    )

    await page.goto(`${docsURL}/docs/faqs/`)
    const main = page.getByRole('main')
    await expect(main.locator('code', { hasText: 'console.' }).first()).toHaveText(
      `https://console.${baseDomain}`,
    )
    await expect(main.locator('code', { hasText: account.org }).first()).toHaveText(loginServer)
    await expect(main.locator('code', { hasText: tailnetName })).toHaveText(tailnetName)
    await expect(main.locator('code', { hasText: '--login-server=' })).toHaveText(
      `tailscale up --login-server=${loginServer}`,
    )
  })

  test('keep the placeholders for visitors who are not signed in', async ({ browser }) => {
    // The project's signed-in storage state would apply otherwise.
    const context = await browser.newContext({
      ignoreHTTPSErrors: localTLS,
      storageState: { cookies: [], origins: [] },
    })
    try {
      const page = await context.newPage()
      const answered = page.waitForResponse((r) => r.url().endsWith('/api/docs-context'))
      await page.goto(`${docsURL}/docs/connect/`)
      expect((await answered).status()).toBe(401)
      await expect(page.locator('pre').filter({ hasText: 'tailscale up' }).first()).toContainText(
        '--login-server=https://<org>.<BASE_DOMAIN>',
      )

      await page.goto(`${docsURL}/docs/faqs/`)
      // The console's URL doesn't depend on the account.
      await expect(
        page.getByRole('main').locator('code', { hasText: 'console.' }).first(),
      ).toHaveText(`https://console.${baseDomain}`)
      await expect(page.getByText('Tailnet name: the DNS suffix')).toContainText(
        '<tailnet label>.<CONTENT_DOMAIN>',
      )
    } finally {
      await context.close()
    }
  })
})
