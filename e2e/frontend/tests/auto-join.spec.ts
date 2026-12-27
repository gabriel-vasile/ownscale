import type { Browser, Page } from '@playwright/test'
import { baseURL, localTLS } from './connectivity/environment'
import {
  dismissRename,
  expect,
  signIn,
  submitDexLogin,
  submitSignIn,
  test,
} from './support/account'
import { confirmDialog } from './support/confirm'

const owner = 'owner@autojoin.test'
const colleague = 'colleague@autojoin.test'
// personal's email domain is public, so it proves no company.
const personal = 'ownscale-e2e@gmail.com'

const turnOnLabel = 'Let SSO accounts at autojoin.test join'
const turnedOnText = 'SSO accounts at autojoin.test can join.'
const ownerWithoutCompanyText = "this organization's owner doesn't sign in with a company account"

// Tests may create two organizations.
test.describe.configure({ timeout: 120_000 })

async function newPage(browser: Browser): Promise<Page> {
  const context = await browser.newContext({
    baseURL,
    storageState: { cookies: [], origins: [] },
    ignoreHTTPSErrors: localTLS,
  })
  return context.newPage()
}

// deleteAccounts deletes the account each page is signed in to, if any. An
// owner can only be deleted once alone, so they may need a second pass.
async function deleteAccounts(pages: Page[]): Promise<void> {
  for (const page of pages) await page.request.delete('/api/account')
  for (const page of pages) {
    const res = await page.request.delete('/api/account')
    // 401: there is no account.
    expect([200, 204, 401], `DELETE /api/account: HTTP ${res.status()}`).toContain(res.status())
  }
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

// submitAndLand signs page in as email and waits until the login flow ends.
async function submitAndLand(page: Page, email: string): Promise<void> {
  await submitSignIn(page, email)
  await page.waitForURL((url) => url.origin === baseURL && !url.pathname.startsWith('/auth/'), {
    timeout: 30_000,
  })
}

// joinAsAdmin signs page up as email through an admin invite from inviter.
async function joinAsAdmin(inviter: Page, page: Page, email: string): Promise<void> {
  const res = await inviter.request.post('/api/invites', { data: { role: 'admin' } })
  expect(res.ok(), `POST /api/invites: HTTP ${res.status()}`).toBe(true)
  const { invite } = await res.json()
  await page.goto(`/invite/${invite.token}`)
  await page.getByRole('link', { name: 'Create account to join' }).click()
  await page.getByRole('link', { name: 'Sign up with SSO' }).click()
  await submitDexLogin(page, email)
  await dismissRename(page)
  expect(await orgDomain(page)).toBe(await orgDomain(inviter))
}

async function turnOnAutoJoin(page: Page): Promise<void> {
  await page.goto('/invitations')
  await page.getByRole('button', { name: turnOnLabel }).click()
  await expect(page.getByText(turnedOnText)).toBeVisible()
}

async function makeOwner(page: Page, email: string): Promise<void> {
  await page.goto('/users')
  const row = page.getByRole('row').filter({ hasText: email })
  await row.getByRole('button', { name: 'Make owner' }).click()
  await expect(page.getByRole('dialog').getByText('Auto-join turns off unless')).toBeVisible()
  await confirmDialog(page, 'Transfer ownership')
  await expect(row.getByText('Owner', { exact: true })).toBeVisible()
}

// expectCannotTurnOn checks that the console explains why with text, and
// that the server refuses too.
async function expectCannotTurnOn(page: Page, text: string, status: number): Promise<void> {
  await page.goto('/invitations')
  await expect(page.getByText(text)).toBeVisible()
  await expect(page.getByRole('button', { name: turnOnLabel })).toBeHidden()
  expect((await page.request.post('/api/join-rules')).status()).toBe(status)
}

let ownerPage: Page
let colleaguePage: Page
let personalPage: Page

test.beforeAll(async ({ browser }) => {
  // An interrupted run may have left accounts behind.
  const pages: Page[] = []
  try {
    for (const email of [owner, colleague, personal]) {
      const page = await newPage(browser)
      pages.push(page)
      await submitAndLand(page, email)
    }
    await deleteAccounts(pages)
  } finally {
    for (const page of pages) await page.context().close()
  }
})

test.beforeEach(async ({ browser }) => {
  ownerPage = await newPage(browser)
  colleaguePage = await newPage(browser)
  personalPage = await newPage(browser)
})

test.afterEach(async () => {
  const pages = [colleaguePage, personalPage, ownerPage]
  try {
    await deleteAccounts(pages)
  } finally {
    for (const page of pages) await page.context().close()
  }
})

test.describe('a colleague signing up', () => {
  test.beforeEach(async () => {
    await signIn(ownerPage, owner)
    await turnOnAutoJoin(ownerPage)
    await submitAndLand(colleaguePage, colleague)
    await expect(colleaguePage).toHaveURL(/\/join$/)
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
    await dismissRename(colleaguePage)
    expect(await orgDomain(colleaguePage)).not.toBe(await orgDomain(ownerPage))
    expect((await members(ownerPage)).map((m) => m.email)).toEqual([owner])
  })

  test('a colleague is refused once auto-join is off, but can still create an organization', async () => {
    await ownerPage.getByRole('button', { name: 'Turn off' }).click()
    await confirmDialog(ownerPage, 'Turn off')
    await expect(ownerPage.getByText(turnedOnText)).toBeHidden()

    await colleaguePage.getByRole('button', { name: 'Request to join' }).click()
    await expect(
      colleaguePage.getByText('no longer accepts people from autojoin.test'),
    ).toBeVisible()
    expect((await members(ownerPage)).map((m) => m.email)).toEqual([owner])

    await colleaguePage.getByRole('button', { name: 'Create my own organization' }).click()
    await dismissRename(colleaguePage)
  })
})

test('an admin with a company login can turn it on only once they own the organization', async () => {
  await signIn(personalPage, personal)
  await joinAsAdmin(personalPage, ownerPage, owner)

  await expectCannotTurnOn(personalPage, ownerWithoutCompanyText, 400)
  await expectCannotTurnOn(ownerPage, ownerWithoutCompanyText, 403)

  await makeOwner(personalPage, owner)
  await turnOnAutoJoin(ownerPage)
})

test("an admin without a company login can't turn it on for the owner's company", async () => {
  await signIn(ownerPage, owner)
  await joinAsAdmin(ownerPage, personalPage, personal)

  await expectCannotTurnOn(
    personalPage,
    'Only admins who sign in with a company account at autojoin.test',
    400,
  )
})

test('transferring ownership to a personal account turns it off', async () => {
  await signIn(ownerPage, owner)
  await turnOnAutoJoin(ownerPage)
  await joinAsAdmin(ownerPage, personalPage, personal)

  await makeOwner(ownerPage, personal)
  await expectCannotTurnOn(ownerPage, ownerWithoutCompanyText, 403)
  await expect(ownerPage.getByText(turnedOnText)).toBeHidden()

  // A new colleague gets their own organization, without being asked.
  await signIn(colleaguePage, colleague)
  expect(await orgDomain(colleaguePage)).not.toBe(await orgDomain(ownerPage))
})

test('transferring ownership within the company keeps it on', async () => {
  await signIn(ownerPage, owner)
  await turnOnAutoJoin(ownerPage)
  await joinAsAdmin(ownerPage, colleaguePage, colleague)

  await makeOwner(ownerPage, colleague)
  await colleaguePage.goto('/invitations')
  await expect(colleaguePage.getByText(turnedOnText)).toBeVisible()
})
