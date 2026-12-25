import { randomBytes } from 'node:crypto'
import type { Locator, Page } from '@playwright/test'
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

  let deleteAccount = false

  test.beforeEach(async ({ page }) => {
    test.setTimeout(120_000)
    await signUpWithPasskey(page, `e2e-${randomBytes(4).toString('hex')}`)
    deleteAccount = true
  })

  test.afterEach(async ({ page }) => {
    if (!deleteAccount) return
    deleteAccount = false
    const deleted = await page.request.delete('/api/account')
    expect(deleted.ok(), `DELETE /api/account: HTTP ${deleted.status()}`).toBeTruthy()
  })

  test('a new organization can be renamed from the dialog on Devices', async ({ page }) => {
    const dialog = renameDialog(page)
    await expect(dialog).toBeVisible()
    const before = await page.request.get('/api/login-server').then((r) => r.json())
    const oldHost = new URL(before.loginServer).hostname
    expect((await getHost(oldHost, '/health')).status).toBe(200)

    const input = dialog.getByRole('textbox', { name: 'New organization name' })
    await input.fill('c0nsole')
    await dialog.getByRole('button', { name: 'Rename' }).click()
    await expect(dialog).toContainText('looks too much like "console"')

    const subdomain = `e2e${randomBytes(4).toString('hex')}`
    await input.fill(subdomain)
    await dialog.getByRole('button', { name: 'Rename' }).click()
    await expect(dialog).toBeHidden({ timeout: 60_000 })

    expect((await getHost(`${subdomain}.${baseDomain}`, '/health')).status).toBe(200)
    expect((await getHost(oldHost, '/health')).status).toBe(404)
    const session = await page.request.get('/api/session').then((r) => r.json())
    expect(session.organization?.Domain).toBe(`${subdomain}.${baseDomain}`)

    await reloadDevices(page)
    await expect(dialog).toBeHidden()
  })

  test('dismissing the rename dialog lasts until the next login', async ({ page }) => {
    const dialog = renameDialog(page)
    const explanation = page.getByRole('dialog', { name: 'Rename later?' })
    await expect(dialog).toBeVisible()

    // Leaving the page isn't a dismissal.
    await page.goto('/user-settings')
    await page.getByRole('link', { name: 'Devices' }).click()
    await expect(dialog).toBeVisible()

    const input = dialog.getByRole('textbox', { name: 'New organization name' })
    await input.fill('acmeteam')
    await dialog.getByRole('button', { name: 'Dismiss' }).click()
    await expect(explanation).toContainText('log out and log back in')
    await expect(dialog).toBeHidden()
    await explanation.getByRole('button', { name: 'Cancel' }).click()
    await expect(input).toHaveValue('acmeteam')

    await page.keyboard.press('Escape')
    await expect(explanation).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(explanation).toBeHidden()
    await expect(input).toHaveValue('acmeteam')

    await dialog.getByRole('button', { name: 'Dismiss' }).click()
    await confirmDialog(page, 'Dismiss')
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await page.reload()
    await expect(page.getByText('No devices registered yet.')).toBeVisible()
    await expect(dialog).toBeHidden()

    await page.getByRole('button', { name: 'Logout' }).click()
    await expect(page).toHaveURL(/\/login/)
    await page.getByRole('button', { name: 'Sign in with a passkey' }).click()
    await expect(dialog).toBeVisible({ timeout: 15_000 })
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

    await page.goto('/devices')
    await expect(page.getByRole('row').filter({ hasText: machine.hostname })).toBeVisible()
    await expect(renameDialog(page)).toBeHidden()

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
  await expect(renameDialog(page)).toBeVisible({ timeout: 60_000 })
}

function renameDialog(page: Page): Locator {
  return page.getByRole('dialog', { name: 'Rename your organization' })
}

// reloadDevices reloads Devices and waits for what decides on the dialog.
async function reloadDevices(page: Page): Promise<void> {
  const loaded = page.waitForResponse('**/api/login-server')
  await page.goto('/devices')
  await loaded
  await expect(page.getByText('No devices registered yet.')).toBeVisible()
}
