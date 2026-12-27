import type { Browser, Page } from '@playwright/test'
import { baseURL, localTLS } from './connectivity/environment'
import { dismissRename, expect, test } from './support/account'

// Accounts of the fake Microsoft, see e2e/fakeproviders/microsoft.go.
const owner = 'owner@contoso.test'
const colleague = 'colleague@contoso.test'
// outsider has an address at contoso.test, but belongs to another tenant.
const outsider = 'outsider@fabrikam.test'
const personal = 'personal@contoso.test'

test.skip(!localTLS, 'fake providers run only in the dev stack')
test.describe.configure({ timeout: 120_000 })

async function newPage(browser: Browser): Promise<Page> {
  const context = await browser.newContext({
    baseURL,
    storageState: { cookies: [], origins: [] },
    ignoreHTTPSErrors: localTLS,
  })
  return context.newPage()
}

// signInWithMicrosoft signs page in as account and waits until the login ends.
async function signInWithMicrosoft(page: Page, account: string): Promise<void> {
  await page.goto('/login')
  await page.getByRole('link', { name: 'Sign in with Microsoft' }).click()
  await page.getByRole('link', { name: account }).click()
  await page.waitForURL((url) => url.origin === baseURL && !url.pathname.startsWith('/auth/'), {
    timeout: 30_000,
  })
}

async function orgDomain(page: Page): Promise<string> {
  const session = await page.request.get('/api/session').then((r) => r.json())
  return session.organization.Domain
}

let pages: Record<string, Page>

// deleteAccounts takes two passes, as an owner can only be deleted once alone.
async function deleteAccounts(): Promise<void> {
  for (const page of Object.values(pages)) await page.request.delete('/api/account')
  for (const page of Object.values(pages)) {
    const res = await page.request.delete('/api/account')
    expect([200, 204, 401], `DELETE /api/account: HTTP ${res.status()}`).toContain(res.status())
  }
}

test.beforeEach(async ({ browser }) => {
  pages = {}
  for (const account of [owner, colleague, outsider, personal])
    pages[account] = await newPage(browser)
})

test.afterEach(async () => {
  try {
    await deleteAccounts()
  } finally {
    for (const page of Object.values(pages)) await page.context().close()
  }
})

test('only people from the same Microsoft tenant are offered the organization', async () => {
  // An interrupted run may have left accounts behind.
  for (const [account, page] of Object.entries(pages)) await signInWithMicrosoft(page, account)
  await deleteAccounts()

  const ownerPage = pages[owner]
  await signInWithMicrosoft(ownerPage, owner)
  await dismissRename(ownerPage)
  await ownerPage.goto('/invitations')
  await ownerPage
    .getByRole('button', { name: 'Let Microsoft accounts at contoso.test join' })
    .click()
  await expect(ownerPage.getByText('Microsoft accounts at contoso.test can join.')).toBeVisible()
  const org = await orgDomain(ownerPage)

  for (const account of [outsider, personal]) {
    await signInWithMicrosoft(pages[account], account)
    await dismissRename(pages[account])
    expect(await orgDomain(pages[account]), account).not.toBe(org)
  }

  const colleaguePage = pages[colleague]
  await signInWithMicrosoft(colleaguePage, colleague)
  await expect(colleaguePage).toHaveURL(/\/join$/)
  await expect(colleaguePage.getByText('accepts people from contoso.test')).toBeVisible()
  await expect(colleaguePage.getByText(org, { exact: true })).toBeVisible()
  await colleaguePage.getByRole('button', { name: 'Request to join' }).click()
  await expect(colleaguePage.getByText(`asked to join ${org}`)).toBeVisible()

  await ownerPage.goto('/users')
  const row = ownerPage.getByRole('row').filter({ hasText: colleague })
  await row.getByRole('button', { name: 'Approve' }).click()
  await expect(colleaguePage.getByRole('link', { name: 'Devices' })).toBeVisible({
    timeout: 20_000,
  })
  expect(await orgDomain(colleaguePage)).toBe(org)
})

test("a personal Microsoft account can't turn on auto-join", async () => {
  const page = pages[personal]
  await signInWithMicrosoft(page, personal)
  await dismissRename(page)
  await page.goto('/invitations')
  await expect(
    page.getByText("this organization's owner doesn't sign in with a company account"),
  ).toBeVisible()
  expect((await page.request.post('/api/join-rules')).status()).toBe(400)
})
