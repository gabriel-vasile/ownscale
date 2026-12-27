import { createHmac } from 'node:crypto'
import type { Page } from '@playwright/test'
import { baseDomain, localTLS } from './connectivity/environment'
import { dismissRename, expect, test } from './support/account'
import {
  registerRealMachine,
  teardownRealMachine,
  trafficBetween,
  type RealMachine,
} from './support/realMachine'
import { deleteAccounts, newPage, orgDomain, waitForLanding } from './support/throwaway'

// Accounts of the fake GitHub, see e2e/fakeproviders/github.go. The owners own
// one GitHub organization each, and dev is a member of both.
const owner = 'mmmm'
const secondOwner = 'second-owner'
const dev = 'shared-dev'
const octoOne = { login: 'octo-one', id: 501 }
const devID = 9003
// The secret in compose.dev.yaml.
const webhookSecret = 'fake-webhook-secret'

test.skip(!localTLS, 'fake providers run only in the dev stack')
test.describe.configure({ timeout: 300_000 })

async function signInWithGitHub(page: Page, account: string): Promise<void> {
  await page.goto('/login')
  await page.getByRole('link', { name: 'Sign in with GitHub' }).click()
  await page.getByRole('link', { name: account }).click()
  await waitForLanding(page)
}

interface GitHubState {
  installed?: string[]
  removed?: Record<string, string[]>
}

async function setGitHub(page: Page, state: GitHubState = {}): Promise<void> {
  const res = await page.request.post(`https://dex.${baseDomain}/fake/github/control`, {
    data: state,
  })
  expect(res.ok()).toBe(true)
}

// sendWebhook tells Ownscale what GitHub does when dev joins or leaves
// octo-one. It returns the response's status.
async function sendWebhook(page: Page, action: string, secret = webhookSecret): Promise<number> {
  const body = JSON.stringify({
    action,
    organization: octoOne,
    membership: { user: { id: devID, login: dev } },
  })
  const signature = createHmac('sha256', secret).update(body).digest('hex')
  const res = await page.request.post('/api/directory/github/webhook', {
    headers: {
      'Content-Type': 'application/json',
      'X-GitHub-Event': 'organization',
      'X-Hub-Signature-256': `sha256=${signature}`,
    },
    data: Buffer.from(body),
  })
  return res.status()
}

async function nameOrganization(page: Page, name: string): Promise<void> {
  await page.goto('/invitations')
  await page.getByLabel('GitHub organization').fill(name)
  await page.getByRole('button', { name: 'Connect GitHub' }).click()
}

async function installAndConnect(page: Page, account: string, name: string): Promise<void> {
  await nameOrganization(page, name)
  await page.getByRole('link', { name }).click()
  await page.getByRole('link', { name: account }).click()
  await waitForLanding(page)
  await expect(page.getByText(`GitHub accounts in ${name} can join.`)).toBeVisible()
}

async function syncNow(page: Page): Promise<void> {
  const synced = page.waitForResponse((r) => r.url().endsWith('/api/directory/sync'))
  await page.getByRole('button', { name: 'Sync now' }).click()
  expect((await synced).status()).toBe(200)
}

async function machinesStatus(page: Page): Promise<number> {
  return (await page.request.get('/api/machines')).status()
}

let pages: Record<string, Page>

test.beforeEach(async ({ browser }) => {
  pages = {}
  for (const account of [owner, secondOwner, dev]) {
    pages[account] = await newPage(browser)
    // An interrupted run may have left accounts behind.
    await setGitHub(pages[account])
    await signInWithGitHub(pages[account], account)
    await deleteAccounts([pages[account]])
  }
  for (const account of [owner, secondOwner]) {
    await signInWithGitHub(pages[account], account)
    await dismissRename(pages[account])
  }
})

test.afterEach(async () => {
  try {
    await deleteAccounts(Object.values(pages))
    await setGitHub(pages[owner])
  } finally {
    for (const page of Object.values(pages)) await page.context().close()
  }
})

test('a GitHub member chooses an organization, and is suspended when they leave', async () => {
  const ownerPage = pages[owner]
  const devPage = pages[dev]
  // Its devices need a name in /etc/hosts. GitHub logins get no fixed
  // subdomain, because GitHub doesn't vouch for their email here.
  const renamed = await ownerPage.request.put('/api/login-server', { data: { subdomain: 'mmmm' } })
  expect(renamed.status()).toBe(200)
  await installAndConnect(ownerPage, owner, octoOne.login)
  await installAndConnect(pages[secondOwner], secondOwner, 'octo-two')
  const org = await orgDomain(ownerPage)

  await signInWithGitHub(devPage, dev)
  const picker = devPage.getByLabel('Organization to join')
  await picker.selectOption({ label: `octo-two (${await orgDomain(pages[secondOwner])})` })
  await expect(devPage.getByText('accepts people from octo-two')).toBeVisible()
  await picker.selectOption({ label: `octo-one (${org})` })
  await expect(devPage.getByText('accepts people from octo-one')).toBeVisible()
  await devPage.getByRole('button', { name: 'Request to join' }).click()
  await expect(devPage.getByText(`asked to join ${org}`)).toBeVisible()

  await ownerPage.goto('/users')
  await ownerPage
    .getByRole('row')
    .filter({ hasText: `${dev}@octo.test` })
    .getByRole('button', { name: 'Approve' })
    .click()
  await expect.poll(() => machinesStatus(devPage)).toBe(200)
  await devPage.goto('/')
  await dismissRename(devPage)

  const subdomain = org.replace(`.${baseDomain}`, '')
  const machines: RealMachine[] = []
  try {
    machines.push(await registerRealMachine(ownerPage, subdomain))
    machines.push(await registerRealMachine(devPage, subdomain))
    const expectTraffic = await trafficBetween(machines[0], machines[1])
    await expectTraffic(true)

    expect(await sendWebhook(devPage, 'member_removed', 'wrong secret')).toBe(401)
    expect(await machinesStatus(devPage)).toBe(200)

    expect(await sendWebhook(devPage, 'member_removed')).toBe(204)
    expect(await machinesStatus(devPage)).toBe(403)
    await expectTraffic(false)

    expect(await sendWebhook(devPage, 'member_added')).toBe(204)
    // The same device works again, without a new login.
    await expectTraffic(true)

    // A webhook that never arrived is caught by the next sync.
    const installed = [octoOne.login, 'octo-two']
    await setGitHub(ownerPage, { installed, removed: { [octoOne.login]: [dev] } })
    await ownerPage.goto('/invitations')
    await syncNow(ownerPage)
    expect(await machinesStatus(devPage)).toBe(403)
    await expectTraffic(false)

    await setGitHub(ownerPage, { installed })
    await syncNow(ownerPage)
    await expectTraffic(true)

    // Uninstalling the app suspends nobody.
    await setGitHub(ownerPage)
    await syncNow(ownerPage)
    await expect(ownerPage.getByText('no longer installed')).toBeVisible()
    expect(await machinesStatus(devPage)).toBe(200)
  } finally {
    for (const m of machines) await teardownRealMachine(m)
  }
})

test("nobody can connect someone else's GitHub organization", async () => {
  const page = pages[secondOwner]
  // Its owner already installed the app, for example for another server.
  await setGitHub(page, { installed: [octoOne.login] })
  await nameOrganization(page, octoOne.login)
  await page.getByRole('link', { name: secondOwner }).click()
  await waitForLanding(page)
  await expect(page.getByText('Only an owner of that GitHub organization')).toBeVisible()
  await expect(page.getByText('can join.')).toHaveCount(0)
})
