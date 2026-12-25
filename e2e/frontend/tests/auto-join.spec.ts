import type { Browser, Page } from '@playwright/test'
import { baseURL, localTLS } from './connectivity/environment'
import { expect, signIn, submitSignIn, test } from './support/account'
import { confirmDialog } from './support/confirm'

const owner = 'owner@autojoin.test'
const colleague = 'colleague@autojoin.test'

// Each test may create two organizations.
test.describe.configure({ timeout: 120_000 })

async function newPage(browser: Browser): Promise<Page> {
  const context = await browser.newContext({
    baseURL,
    storageState: { cookies: [], origins: [] },
    ignoreHTTPSErrors: localTLS,
  })
  return context.newPage()
}

async function deleteAccount(page: Page): Promise<void> {
  const res = await page.request.delete('/api/account')
  // 401: there is no account.
  expect([200, 204, 401], `DELETE /api/account: HTTP ${res.status()}`).toContain(res.status())
}

async function orgDomain(page: Page): Promise<string> {
  const session = await page.request.get('/api/session').then((r) => r.json())
  return session.organization.Domain
}

async function members(page: Page): Promise<{ id: string; email: string }[]> {
  const res = await page.request.get('/api/members')
  expect(res.ok()).toBe(true)
  return (await res.json()).members
}

// signUpColleague signs colleague in for the first time, up to the page
// asking whether to join.
async function signUpColleague(page: Page): Promise<void> {
  const landed = (url: URL) => url.origin === baseURL && !url.pathname.startsWith('/auth/')
  await submitSignIn(page, colleague)
  await page.waitForURL(landed, { timeout: 30_000 })
  if (new URL(page.url()).pathname !== '/join') {
    // An interrupted run left the account behind.
    await deleteAccount(page)
    await submitSignIn(page, colleague)
  }
  await expect(page).toHaveURL(/\/join$/, { timeout: 30_000 })
}

let ownerPage: Page
let colleaguePage: Page

test.beforeEach(async ({ browser }) => {
  ownerPage = await newPage(browser)
  colleaguePage = await newPage(browser)

  await signIn(ownerPage, owner)
  for (const m of await members(ownerPage)) {
    if (m.email !== owner) await ownerPage.request.delete(`/api/members/${m.id}`)
  }
  await ownerPage.goto('/invitations')
  const turnOn = ownerPage.getByRole('button', { name: 'Let SSO accounts at autojoin.test join' })
  const turnedOn = ownerPage.getByText('SSO accounts at autojoin.test can join.')
  await expect(turnOn.or(turnedOn)).toBeVisible()
  if (await turnOn.isVisible()) await turnOn.click()
  await expect(turnedOn).toBeVisible()

  await signUpColleague(colleaguePage)
})

test.afterEach(async () => {
  // The owner can only delete their account once alone.
  try {
    await deleteAccount(colleaguePage)
    await deleteAccount(ownerPage)
  } finally {
    await colleaguePage.context().close()
    await ownerPage.context().close()
  }
})

test('a colleague sees whose organization it is, asks to join and is approved', async () => {
  const org = await orgDomain(ownerPage)
  await expect(colleaguePage.getByText(org, { exact: true })).toBeVisible()
  await expect(colleaguePage.getByText(owner)).toBeVisible()
  // No account exists before they choose.
  expect((await colleaguePage.request.get('/api/session')).status()).toBe(401)
  expect((await members(ownerPage)).map((m) => m.email)).toEqual([owner])

  await colleaguePage.getByRole('button', { name: 'Request to join' }).click()
  await expect(colleaguePage.getByText(`asked to join ${org}`)).toBeVisible()

  await ownerPage.goto('/users')
  const row = ownerPage.getByRole('row').filter({ hasText: colleague })
  await expect(row.getByText('Pending approval')).toBeVisible()
  await row.getByRole('button', { name: 'Approve' }).click()
  await expect(row.getByText('Pending approval')).toBeHidden()

  // The waiting page notices by itself.
  await expect(colleaguePage.getByRole('link', { name: 'Devices' })).toBeVisible({
    timeout: 20_000,
  })
  expect(await orgDomain(colleaguePage)).toBe(org)
})

test('a colleague deletes their pending account and creates their own organization', async () => {
  await colleaguePage.getByRole('button', { name: 'Request to join' }).click()
  await colleaguePage.getByRole('button', { name: 'Delete my account' }).click()
  await confirmDialog(colleaguePage, 'Delete my account')
  await expect(colleaguePage).toHaveURL(/\/login$/)
  expect((await members(ownerPage)).map((m) => m.email)).toEqual([owner])

  await submitSignIn(colleaguePage, colleague)
  await expect(colleaguePage).toHaveURL(/\/join$/, { timeout: 30_000 })
  await colleaguePage.getByRole('button', { name: 'Create my own organization' }).click()
  await expect(colleaguePage.getByRole('link', { name: 'Devices' })).toBeVisible({
    timeout: 30_000,
  })
  expect(await orgDomain(colleaguePage)).not.toBe(await orgDomain(ownerPage))
  expect((await members(ownerPage)).map((m) => m.email)).toEqual([owner])
})

test('a colleague is refused once auto-join is off, but can still create an organization', async () => {
  await ownerPage.getByRole('button', { name: 'Turn off' }).click()
  await confirmDialog(ownerPage, 'Turn off')
  await expect(ownerPage.getByText('SSO accounts at autojoin.test can join.')).toBeHidden()

  await colleaguePage.getByRole('button', { name: 'Request to join' }).click()
  await expect(colleaguePage.getByText('no longer accepts people from autojoin.test')).toBeVisible()
  expect((await members(ownerPage)).map((m) => m.email)).toEqual([owner])

  await colleaguePage.getByRole('button', { name: 'Create my own organization' }).click()
  await expect(colleaguePage.getByRole('link', { name: 'Devices' })).toBeVisible({
    timeout: 30_000,
  })
})
