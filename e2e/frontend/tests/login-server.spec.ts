import { randomBytes } from 'node:crypto'
import type { Page } from '@playwright/test'
import { expect, test } from './support/account'
import { baseDomain } from './connectivity/environment'
import { confirmDialog } from './support/confirm'
import { getHost } from './support/hostRequest'
import { registerRealMachine, teardownRealMachine } from './support/realMachine'
import { addVirtualAuthenticator } from './support/webauthn'

// A throwaway passkey user's organization has no devices yet, and is
// deleted with the account, so renames don't touch the shared e2e orgs.
test.describe('without devices', () => {
  // test.use at file scope would also log out the worker's test below.
  test.use({ storageState: { cookies: [], origins: [] } })

  test('a new organization can change its login server from Devices', async ({ page }) => {
    test.setTimeout(120_000)
    await signUpWithPasskey(page, `e2e-${randomBytes(4).toString('hex')}`)
    try {
      await page.goto('/devices')
      const card = page
        .locator('.card')
        .filter({ has: page.getByRole('heading', { name: 'Login server' }) })
      await expect(card).toBeVisible({ timeout: 30_000 })
      const before = await page.request.get('/api/login-server').then((r) => r.json())
      const oldHost = new URL(before.loginServer).hostname
      expect((await getHost(oldHost, '/health')).status).toBe(200)

      const input = card.getByRole('textbox', { name: 'New login server name' })
      await input.fill('c0nsole')
      await card.getByRole('button', { name: 'Change' }).click()
      await confirmDialog(page, 'Change')
      await expect(card).toContainText('looks too much like "console"')

      const subdomain = `e2e${randomBytes(4).toString('hex')}`
      const newURL = `https://${subdomain}.${baseDomain}`
      await input.fill(subdomain)
      await card.getByRole('button', { name: 'Change' }).click()
      await confirmDialog(page, 'Change')
      await expect(card.locator('code')).toHaveText(newURL, { timeout: 60_000 })
      await expect(card).toContainText('2 changes left')

      expect((await getHost(`${subdomain}.${baseDomain}`, '/health')).status).toBe(200)
      expect((await getHost(oldHost, '/health')).status).toBe(404)
      const session = await page.request.get('/api/session').then((r) => r.json())
      expect(session.organization?.Domain).toBe(`${subdomain}.${baseDomain}`)
    } finally {
      const deleted = await page.request.delete('/api/account')
      expect(deleted.ok(), `DELETE /api/account: HTTP ${deleted.status()}`).toBeTruthy()
    }
  })
})

// Uses the worker's organization: the rename is refused, so it keeps its name.
test('the login server is fixed once a device joined', async ({ page, account }) => {
  test.setTimeout(120_000)
  const machine = await registerRealMachine(page, account.org)
  try {
    const info = await page.request.get('/api/login-server').then((r) => r.json())
    expect(info.hasMachines).toBe(true)
    expect(info.loginServer).toBe(`https://${account.org}.${baseDomain}`)

    const loaded = page.waitForResponse('**/api/login-server')
    await page.goto('/devices')
    await loaded
    await expect(page.getByRole('row').filter({ hasText: machine.hostname })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Login server' })).toBeHidden()

    const res = await page.request.put('/api/login-server', {
      data: { subdomain: `e2e${randomBytes(4).toString('hex')}` },
    })
    expect(res.status()).toBe(409)
    expect(await res.text()).toContain("can't change once machines joined")
    const session = await page.request.get('/api/session').then((r) => r.json())
    expect(session.organization?.Domain).toBe(`${account.org}.${baseDomain}`)
  } finally {
    await teardownRealMachine(machine)
  }
})

async function signUpWithPasskey(page: Page, username: string): Promise<void> {
  await addVirtualAuthenticator(page)
  await page.goto('/signup')
  await page.locator('#passkey-username').fill(username)
  await page.getByRole('button', { name: 'Continue with passkey' }).click()
  await expect(page.getByRole('button', { name: 'Logout' })).toBeVisible({ timeout: 60_000 })
}
