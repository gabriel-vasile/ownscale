import type { Page } from '@playwright/test'
import { baseDomain, localTLS } from './connectivity/environment'
import { dismissRename, expect, test } from './support/account'
import { confirmDialog } from './support/confirm'
import {
  registerRealMachine,
  teardownRealMachine,
  trafficBetween,
  type RealMachine,
} from './support/realMachine'
import { deleteAccounts, newPage, orgDomain, waitForLanding } from './support/throwaway'

// Accounts of the fake Google, see e2e/fakeproviders/google.go. Only the
// owner may list workspace.test's users.
const owner = 'llll@workspace.test'
const worker = 'worker@workspace.test'
const otherCompany = 'admin@other-workspace.test'

test.skip(!localTLS, 'fake providers run only in the dev stack')
test.describe.configure({ timeout: 300_000 })

async function signInWithGoogle(page: Page, account: string): Promise<void> {
  await page.goto('/login')
  await page.getByRole('link', { name: 'Sign in with Google' }).click()
  await page.getByRole('link', { name: account }).click()
  await waitForLanding(page)
}

// setGoogle changes the fake directory. It returns how many of its refresh
// tokens are valid.
async function setGoogle(
  page: Page,
  directory: { state?: Record<string, string>; listing?: 'empty' | 'failing' } = {},
): Promise<number> {
  const res = await page.request.post(`https://dex.${baseDomain}/fake/google/control`, {
    data: directory,
  })
  expect(res.ok()).toBe(true)
  return (await res.json()).refreshTokens
}

async function connectAs(page: Page, account: string): Promise<void> {
  await page.getByRole('link', { name: 'Connect Google Workspace' }).click()
  await page.getByRole('link', { name: account }).click()
  await waitForLanding(page)
}

async function syncNow(page: Page): Promise<void> {
  const synced = page.waitForResponse((r) => r.url().endsWith('/api/directory/sync'))
  await page.getByRole('button', { name: 'Sync now' }).click()
  expect((await synced).status()).toBe(200)
}

let ownerPage: Page
let workerPage: Page

test.beforeEach(async ({ browser }) => {
  ownerPage = await newPage(browser)
  workerPage = await newPage(browser)
  await setGoogle(ownerPage)
  // An interrupted run may have left accounts behind.
  await signInWithGoogle(ownerPage, owner)
  await deleteAccounts([ownerPage])
  await signInWithGoogle(workerPage, worker)
  await deleteAccounts([workerPage])

  await signInWithGoogle(ownerPage, owner)
  await dismissRename(ownerPage)
  await ownerPage.goto('/invitations')
  await ownerPage
    .getByRole('button', { name: 'Let Google Workspace accounts at workspace.test join' })
    .click()
})

test.afterEach(async () => {
  try {
    await deleteAccounts([ownerPage, workerPage])
    await setGoogle(ownerPage)
  } finally {
    for (const page of [ownerPage, workerPage]) await page.context().close()
  }
})

test('Google Workspace approves a colleague and suspends them when they leave', async () => {
  const org = (await orgDomain(ownerPage)).replace(`.${baseDomain}`, '')
  await connectAs(ownerPage, owner)
  await expect(ownerPage.getByText(`Connected as ${owner}`)).toBeVisible()

  await signInWithGoogle(workerPage, worker)
  await workerPage.getByRole('button', { name: 'Join', exact: true }).click()
  await dismissRename(workerPage)

  const machines: RealMachine[] = []
  try {
    machines.push(await registerRealMachine(ownerPage, org))
    machines.push(await registerRealMachine(workerPage, org))
    const expectTraffic = await trafficBetween(machines[0], machines[1])
    await expectTraffic(true)
    await ownerPage.goto('/invitations')

    // A directory that can't be read, or is suddenly empty, suspends nobody.
    for (const [listing, message] of [
      ['failing', "couldn't be read"],
      ['empty', 'listed no users'],
    ] as const) {
      await setGoogle(ownerPage, { listing })
      await syncNow(ownerPage)
      await expect(ownerPage.getByRole('alert').filter({ hasText: message })).toBeVisible()
      expect((await workerPage.request.get('/api/machines')).status(), listing).toBe(200)
    }
    await expectTraffic(true)

    for (const state of ['suspended', 'deleted']) {
      await setGoogle(ownerPage, { state: { [worker]: state } })
      await syncNow(ownerPage)
      expect((await workerPage.request.get('/api/machines')).status(), state).toBe(403)
      await expectTraffic(false)

      await setGoogle(ownerPage)
      await syncNow(ownerPage)
      // The same device works again, without a new login.
      await expectTraffic(true)
    }
  } finally {
    for (const m of machines) await teardownRealMachine(m)
  }
})

test("only an admin of the same company can connect, and disconnecting gives up Google's access", async () => {
  await connectAs(ownerPage, otherCompany)
  await expect(ownerPage.getByText('belongs to another company')).toBeVisible()
  await connectAs(ownerPage, worker)
  await expect(ownerPage.getByText('can’t list your company’s users')).toBeVisible()

  const before = await setGoogle(ownerPage)
  await connectAs(ownerPage, owner)
  await expect(ownerPage.getByText(`Connected as ${owner}`)).toBeVisible()
  expect(await setGoogle(ownerPage)).toBe(before + 1)

  await ownerPage.getByRole('button', { name: 'Disconnect' }).click()
  await confirmDialog(ownerPage, 'Disconnect')
  await expect(ownerPage.getByRole('link', { name: 'Connect Google Workspace' })).toBeVisible()
  expect(await setGoogle(ownerPage)).toBe(before)
})
