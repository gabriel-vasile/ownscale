import type { APIRequestContext, APIResponse, Page } from '@playwright/test'
import { baseDomain, localTLS } from './connectivity/environment'
import { expect, signIn, submitDexLogin, test } from './support/account'
import { confirmDialog } from './support/confirm'
import { startPendingLogin } from './support/pendingLogin'
import {
  registerRealMachine,
  teardownRealMachine,
  trafficBetween,
  type RealMachine,
} from './support/realMachine'
import {
  deleteAccounts,
  newPage,
  orgDomain,
  removeMembers,
  signUpOwner,
  submitAndLand,
} from './support/throwaway'

const owner = 'kkkk@scim.test'
const leaver = 'leaver@scim.test'
const outsider = 'outsider@other-scim.test'

// leaverID is what an identity provider sends as the leaver's externalId: the
// subject Dex gives their userID in etc/dex/config.yaml. Learning it from a
// sign-in would create an organization.
const leaverID = dexSubject('b7d2f0c4-6a15-4e3b-9f28-000000000005')

// The tests share the owner's organization and its directory.
test.describe.configure({ mode: 'serial', timeout: 300_000 })

// dexSubject encodes userID the way Dex does: a protobuf message of the user
// and connector IDs, in base64url.
function dexSubject(userID: string): string {
  const field = (n: number, value: string) =>
    Buffer.concat([Buffer.from([(n << 3) | 2, value.length]), Buffer.from(value)])
  return Buffer.concat([field(1, userID), field(2, 'local')]).toString('base64url')
}

// Directory sends SCIM requests the way identity providers do: with a token
// and no session.
class Directory {
  constructor(
    private readonly request: APIRequestContext,
    private readonly url: string,
    private readonly token: string,
  ) {}

  send(method: string, path: string, data?: unknown): Promise<APIResponse> {
    return this.request.fetch(this.url + path, {
      method,
      headers: {
        Authorization: `Bearer ${this.token}`,
        'Content-Type': 'application/scim+json',
      },
      data: data === undefined ? undefined : JSON.stringify(data),
    })
  }

  async json(method: string, path: string, data?: unknown) {
    const res = await this.send(method, path, data)
    expect(res.ok(), `${method} ${path}: HTTP ${res.status()} ${await res.text()}`).toBe(true)
    return res.json()
  }
}

const listResponse = 'urn:ietf:params:scim:api:messages:2.0:ListResponse'
const patchOp = 'urn:ietf:params:scim:api:messages:2.0:PatchOp'
const userSchema = 'urn:ietf:params:scim:schemas:core:2.0:User'
const groupSchema = 'urn:ietf:params:scim:schemas:core:2.0:Group'

// connectDirectory turns on auto-join and creates a SCIM token in the console.
async function connectDirectory(page: Page, domain: string): Promise<Directory> {
  await page.goto('/invitations')
  await page.getByRole('button', { name: `Let SSO accounts at ${domain} join` }).click()
  await page.getByRole('button', { name: 'Create SCIM token' }).click()
  const dialog = page.getByRole('dialog')
  const url = await dialog.getByLabel('SCIM URL').inputValue()
  const token = await dialog.getByLabel('Token').inputValue()
  await dialog.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByText('None yet.')).toBeVisible()
  return new Directory(await newAPI(), url, token)
}

let newAPI: () => Promise<APIRequestContext>
let directory: Directory
let ownerPage: Page
let leaverPage: Page
let outsiderPage: Page
const apis: APIRequestContext[] = []

test.beforeAll(async ({ browser, playwright }) => {
  newAPI = async () => {
    const api = await playwright.request.newContext({ ignoreHTTPSErrors: localTLS })
    apis.push(api)
    return api
  }
  ownerPage = await newPage(browser)
  const others = [await newPage(browser), await newPage(browser)]
  try {
    await signUpOwner([
      { page: ownerPage, email: owner },
      { page: others[0], email: leaver },
      { page: others[1], email: outsider },
    ])
  } finally {
    for (const page of others) await page.context().close()
  }
  directory = await connectDirectory(ownerPage, 'scim.test')
})

test.afterAll(async () => {
  try {
    await deleteAccounts([ownerPage])
  } finally {
    await ownerPage.context().close()
    for (const api of apis) await api.dispose()
  }
})

test.beforeEach(async ({ browser }) => {
  leaverPage = await newPage(browser)
  outsiderPage = await newPage(browser)
})

test.afterEach(async () => {
  const pages = [leaverPage, outsiderPage]
  try {
    await removeMembers(ownerPage)
    await deleteAccounts(pages)
  } finally {
    for (const page of pages) await page.context().close()
  }
})

test('a directory adds a colleague and suspends them when they leave', async ({ browser }) => {
  const org = (await orgDomain(ownerPage)).replace(`.${baseDomain}`, '')

  // Okta looks a user up before creating them.
  const filter = encodeURIComponent(`userName eq "${leaver}"`)
  const none = await directory.json('GET', `/Users?filter=${filter}`)
  expect(none).toMatchObject({ schemas: [listResponse], totalResults: 0 })
  const created = await directory.json('POST', '/Users', {
    schemas: [userSchema],
    externalId: leaverID,
    userName: leaver,
    active: true,
    displayName: 'Leaver',
    emails: [{ primary: true, type: 'work', value: leaver }],
  })

  await ownerPage.goto('/users')
  const row = ownerPage.getByRole('row').filter({ hasText: leaver })
  await expect(row.getByText("Hasn't signed in")).toBeVisible()

  // The account is there already, so they aren't asked whether to join.
  await submitAndLand(leaverPage, leaver)
  await expect(leaverPage).not.toHaveURL(/\/join$/)
  expect(await orgDomain(leaverPage)).toBe(await orgDomain(ownerPage))

  const machines: RealMachine[] = []
  try {
    machines.push(await registerRealMachine(ownerPage, org))
    machines.push(await registerRealMachine(leaverPage, org))
    const expectTraffic = await trafficBetween(machines[0], machines[1])
    await expectTraffic(true)

    await directory.json('PATCH', `/Users/${created.id}`, {
      schemas: [patchOp],
      Operations: [{ op: 'replace', value: { active: false } }],
    })
    await expectTraffic(false)

    await ownerPage.goto('/users')
    await expect(row.getByText('Suspended by directory')).toBeVisible()
    await expect(row.getByText("Hasn't signed in")).toBeHidden()
    await expect(row.getByRole('button', { name: 'Restore' })).toBeHidden()
    expect((await leaverPage.request.get('/api/machines')).status()).toBe(403)

    const login = await startPendingLogin(org)
    const refused = await newPage(browser)
    try {
      await refused.goto(await login.authURL())
      await refused.getByRole('link', { name: 'Sign in with SSO', exact: true }).click()
      await submitDexLogin(refused, leaver)
      await expect(refused.getByText('Your account is suspended')).toBeVisible({ timeout: 15_000 })
    } finally {
      await refused.context().close()
      await login.close()
    }

    // Apps made with Okta's wizard replace the whole user, without externalId.
    await directory.json('PUT', `/Users/${created.id}`, {
      schemas: [userSchema],
      userName: leaver,
      active: true,
    })
    await expect(leaverPage.getByRole('link', { name: 'Devices' })).toBeVisible({ timeout: 20_000 })
    // The old device stays logged out; a new login works.
    await expectTraffic(false)
    const again = await registerRealMachine(leaverPage, org)
    machines.push(again)
    await (
      await trafficBetween(again, machines[0], 'web-again')
    )(true)
  } finally {
    for (const m of machines) await teardownRealMachine(m)
  }
})

test('someone deactivated before they sign in is not let in', async () => {
  // Not listed yet: they can ask, and would wait for an admin.
  await submitAndLand(leaverPage, leaver)
  await expect(leaverPage.getByRole('button', { name: 'Request to join' })).toBeVisible()

  const { id } = await directory.json('POST', '/Users', {
    schemas: [userSchema],
    externalId: leaverID,
    userName: leaver,
    name: { givenName: 'Lea', familyName: 'Ver' },
    active: true,
  })
  await directory.json('PATCH', `/Users/${id}`, {
    schemas: [patchOp],
    Operations: [{ op: 'replace', value: { active: false } }],
  })
  await submitAndLand(leaverPage, leaver)
  expect(await orgDomain(leaverPage)).toBe(await orgDomain(ownerPage))
  expect((await leaverPage.request.get('/api/machines')).status()).toBe(403)
})

async function savePolicy(page: Page, policy: string) {
  await page.goto('/access-control')
  const editor = page.locator('textarea')
  await expect(editor).not.toHaveValue('')
  await editor.fill(policy)
  await page.getByRole('button', { name: 'Save' }).click()
  await expect(page.getByText('Policy saved.')).toBeVisible()
}

test('policy rules follow the groups of the directory', async () => {
  const org = (await orgDomain(ownerPage)).replace(`.${baseDomain}`, '')
  const { id } = await directory.json('POST', '/Users', {
    schemas: [userSchema],
    externalId: leaverID,
    userName: leaver,
    active: true,
  })
  await submitAndLand(leaverPage, leaver)
  const group = await directory.json('POST', '/Groups', {
    schemas: [groupSchema],
    displayName: 'Remote Workers',
    members: [],
  })
  const patchGroup = async (...Operations: unknown[]) => {
    const res = await directory.send('PATCH', `/Groups/${group.id}`, {
      schemas: [patchOp],
      Operations,
    })
    expect(res.status(), await res.text()).toBe(204)
  }

  await ownerPage.goto('/access-control')
  const editor = ownerPage.locator('textarea')
  await expect(editor).not.toHaveValue('')
  const original = await editor.inputValue()
  const name = 'group:Remote Workers@scim.test'
  const policy = JSON.stringify({
    acls: [
      { action: 'accept', src: [name], dst: ['*:*'] },
      { action: 'accept', src: ['*'], dst: [`${name}:*`] },
    ],
  })
  const machines: RealMachine[] = []
  try {
    machines.push(await registerRealMachine(ownerPage, org))
    machines.push(await registerRealMachine(leaverPage, org))
    const expectTraffic = await trafficBetween(machines[0], machines[1])
    await expectTraffic(true)
    await savePolicy(ownerPage, policy)
    await expectTraffic(false)

    // Okta's form, then Entra's.
    await patchGroup({ op: 'add', path: 'members', value: [{ value: id, display: leaver }] })
    await expectTraffic(true)
    await patchGroup({ op: 'Remove', path: 'members', value: [{ value: id }] })
    await expectTraffic(false)
    await patchGroup({ op: 'Add', path: 'members', value: [{ value: id }] })
    await expectTraffic(true)

    await ownerPage.goto('/invitations')
    await ownerPage.getByText('1 group for the access control policy').click()
    await expect(ownerPage.getByText(name.toLowerCase(), { exact: true })).toBeVisible()
    await expect(ownerPage.getByText('1 member', { exact: true })).toBeVisible()

    await patchGroup({ op: 'replace', value: { id: group.id, displayName: 'Office' } })
    await expectTraffic(false)
    await ownerPage.goto('/access-control')
    await expect(ownerPage.getByRole('alert').filter({ hasText: name })).toContainText(
      "isn't a group in your directory",
    )
    // The console keeps showing the policy as it was written.
    await expect(editor).toHaveValue(policy)
  } finally {
    for (const m of machines) await teardownRealMachine(m)
    await savePolicy(ownerPage, original)
  }
  expect((await directory.send('DELETE', `/Groups/${group.id}`)).status()).toBe(204)
})

test('a directory reaches only its own organization, with its current token', async () => {
  const { id } = await directory.json('POST', '/Users', {
    schemas: [userSchema],
    externalId: leaverID,
    userName: leaver,
    active: true,
  })

  await signIn(outsiderPage, outsider)
  const other = await connectDirectory(outsiderPage, 'other-scim.test')
  expect((await other.json('GET', '/Users')).totalResults).toBe(0)
  for (const method of ['GET', 'DELETE'])
    expect((await other.send(method, `/Users/${id}`)).status(), method).toBe(404)

  await ownerPage.goto('/invitations')
  await ownerPage.getByRole('button', { name: 'Replace token' }).click()
  await confirmDialog(ownerPage, 'Replace token')
  await expect(ownerPage.getByRole('dialog').getByLabel('Token')).toBeVisible()
  expect((await directory.send('GET', '/Users')).status()).toBe(401)
  await ownerPage.getByRole('dialog').getByRole('button', { name: 'Done' }).click()

  await ownerPage.getByRole('button', { name: 'Disconnect' }).click()
  await confirmDialog(ownerPage, 'Disconnect')
  await expect(ownerPage.getByRole('button', { name: 'Create SCIM token' })).toBeVisible()
})
