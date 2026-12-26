import { test as base, expect, type BrowserContextOptions, type Page } from '@playwright/test'
import { accounts, emailOf, namesOf, storageStateOf } from './accounts'
import { cacheAssets } from './assetCache'
import { dexPassword } from '../connectivity/environment'

export { accounts, dexPassword, emailOf, namesOf, storageStateOf }

// Account is the signed-in identity a test runs as.
export interface Account {
  name: string
  email: string
  // org is the organization's subdomain, e.g. "eeee".
  org: string
  storageState: string
  // invitee is a never-registered identity to invite into org; only
  // frontend workers have one.
  invitee: string
}

// dismissRename waits for the console and keeps its rename dialog closed until
// the next logout. The open dialog hides the page from role locators.
export async function dismissRename(page: Page, timeout = 30_000): Promise<void> {
  const logout = { name: 'Logout' }
  await expect(page.getByRole('button', { ...logout, includeHidden: true })).toBeVisible({
    timeout,
  })
  const session = await page.request.get('/api/session').then((r) => r.json())
  await page.evaluate(
    (id) => localStorage.setItem('rename-org-dismissed', id),
    String(session.user.ID),
  )
  await page.reload()
  await expect(page.getByRole('button', logout)).toBeVisible()
}

// signIn signs page in through Dex as email, starting from /login, and
// waits for the console.
export async function signIn(page: Page, email: string): Promise<void> {
  await submitSignIn(page, email)
  await dismissRename(page)
}

// submitSignIn is signIn for a login that may end somewhere else.
export async function submitSignIn(page: Page, email: string): Promise<void> {
  await page.goto('/login')
  await page.getByRole('link', { name: 'Sign in with SSO' }).click()
  await page.locator('#login').fill(email)
  await page.locator('#password').fill(dexPassword)
  await page.locator('#submit-login').click()
}

// defaultAuthRestrictionsPayload is the empty OIDC login allowlist (orgs.go's
// defaultAuthRestrictions), admitting any upstream login.
const defaultAuthRestrictionsPayload = { domains: [], groups: [], users: [], notes: '' }

// resetAuthRestrictions resets page's signed-in org's OIDC login allowlist
// back to the default (empty) policy. Runs unconditionally during setup, so
// a run interrupted mid-test (e.g. settings-apply.spec.ts's own restore
// never completing) can't leave a later run stuck with a stale restrictive
// allowlist, since orgs are never reset between runs on a persistent stack.
export async function resetAuthRestrictions(page: Page): Promise<void> {
  let lastStatus = 0
  for (let attempt = 1; attempt <= 3; attempt++) {
    const response = await page.request.put('/api/auth-restrictions', {
      data: defaultAuthRestrictionsPayload,
    })
    if (response.ok()) return
    lastStatus = response.status()
    await new Promise((resolve) => setTimeout(resolve, 2_000))
  }
  throw new Error(
    `resetAuthRestrictions: /api/auth-restrictions PUT failed after retries, last HTTP ${lastStatus}`,
  )
}

// removeInvitee removes invitee, and passkey invitees (see
// members-invites.spec.ts), from page's signed-in org if a previous run left
// them there. Invites only apply to brand-new accounts, so a leftover
// invitee would join the next test's org with their old role instead.
export async function removeInvitee(page: Page, invitee: string): Promise<void> {
  const response = await page.request.get('/api/members')
  if (!response.ok())
    throw new Error(`removeInvitee: /api/members GET failed with HTTP ${response.status()}`)
  const { members } = (await response.json()) as { members: { id: string; email: string }[] }
  for (const m of members.filter(
    (m) => m.email === invitee || /^invitee\d+@passkey$/.test(m.email),
  )) {
    const removed = await page.request.delete(`/api/members/${m.id}`)
    if (!removed.ok())
      throw new Error(`removeInvitee: removing ${m.email} failed with HTTP ${removed.status()}`)
  }
}

function loadAccount(name: string): Account {
  const entry = accounts.find((a) => a.name === name)
  if (!entry) throw new Error(`unknown account ${name}: add it to accounts`)
  return {
    name,
    email: emailOf(name),
    org: name,
    storageState: storageStateOf(name),
    invitee: 'invitee' in entry ? entry.invitee : '',
  }
}

// test runs each spec as its worker's account, by parallel index, or as
// accountName when a config sets it (the ssh and serve suites).
export const test = base.extend<
  { storageState: BrowserContextOptions['storageState'] },
  { account: Account; accountName: string | undefined }
>({
  accountName: [undefined, { option: true, scope: 'worker' }],
  account: [
    async ({ accountName }, use, workerInfo) => {
      const name = accountName ?? namesOf('worker')[workerInfo.parallelIndex]
      if (!name)
        throw new Error(
          `no account for worker ${workerInfo.parallelIndex}: add a worker to accounts`,
        )
      await use(loadAccount(name))
    },
    { scope: 'worker' },
  ],
  storageState: async ({ account }, use) => use(account.storageState),
  context: async ({ context }, use) => {
    await cacheAssets(context)
    await use(context)
  },
})

export { expect }
