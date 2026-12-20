import { randomBytes } from 'node:crypto'
import type { Page } from '@playwright/test'
import { expect, test } from '../support/account'
import { ensureDevboxImage, removeDevbox, startDevbox } from '../support/devbox'

const policyWithSSH = `{
  "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
  "ssh": [
    {"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self"], "users": ["root"]},
  ],
}`

async function getPolicy(page: Page): Promise<string> {
  const res = await page.request.get('/api/access-control')
  expect(res.ok(), await res.text()).toBe(true)
  return ((await res.json()) as { content: string }).content
}

async function putPolicy(page: Page, content: string): Promise<void> {
  const res = await page.request.put('/api/access-control', { data: { content } })
  expect(res.ok(), await res.text()).toBe(true)
}

// consoleNodes lists the browser SSH pages' ephemeral nodes.
async function consoleNodes(
  page: Page,
): Promise<{ id: string; name: string; givenName: string }[]> {
  const res = await page.request.get('/api/machines')
  expect(res.ok(), await res.text()).toBe(true)
  const { machines } = (await res.json()) as {
    machines: { id: string; name: string; givenName: string }[]
  }
  return machines.filter((m) => m.name.endsWith('-console-ssh'))
}

// openTerminal opens the SSH page for hostname and waits for a root prompt.
async function openTerminal(page: Page, hostname: string): Promise<void> {
  await page.goto('/devices')
  const row = page.getByRole('row').filter({ hasText: hostname })
  await expect(row).toBeVisible({ timeout: 30_000 })
  await row.getByRole('button', { name: 'Actions', exact: true }).click()
  await page.getByRole('menuitem', { name: 'SSH', exact: true }).click()
  await page.waitForURL(/\/devices\/\d+\/ssh$/, { timeout: 10_000 })
  await connect(page)
}

async function connect(page: Page): Promise<void> {
  await page.getByRole('textbox').fill('root')
  await page.getByRole('button', { name: 'Connect', exact: true }).click()
  // The wasm client is ~27MB and has to join the tailnet before the
  // terminal opens, so give it room.
  await expect(page.locator('.xterm-screen')).toBeVisible({ timeout: 60_000 })
  await expect(page.locator('.xterm-rows')).toContainText('#', { timeout: 60_000 })
}

// The browser SSH page joins the tailnet as an ephemeral node owned by the
// signed-in user, the same headscale user `osa devbox-key` mints keys for,
// so autogroup:self covers both ends.
test('SSH from the browser into a real device', async ({ page, account }) => {
  test.setTimeout(3 * 60_000)
  await ensureDevboxImage()

  const suffix = randomBytes(3).toString('hex')
  const server = `ownscale-e2e-websh-${suffix}`
  const hostname = `websh-${suffix}`
  const original = await getPolicy(page)

  // The wasm client logs its whole tailnet handshake to the console, which
  // is the only way to debug a failed connection: E2E_BROWSER_LOGS=1 keeps it.
  if (process.env.E2E_BROWSER_LOGS) {
    page.on('console', (msg) => console.log(`[browser:${msg.type()}] ${msg.text()}`))
  }
  page.on('pageerror', (err) => console.log(`[browser:pageerror] ${err.message}`))

  // The upstream wasm build uploads client logs to Tailscale's log
  // service; the SSH page stubs those out (muteTailscaleLogs).
  const telemetry: string[] = []
  page.on('request', (req) => {
    if (req.url().includes('log.tailscale.com')) telemetry.push(req.url())
  })

  try {
    await putPolicy(page, policyWithSSH)
    await startDevbox(server, account.org, hostname)

    await page.goto('/devices')
    const row = page.getByRole('row').filter({ hasText: hostname })
    await expect(row).toBeVisible({ timeout: 30_000 })
    await row.getByRole('button', { name: 'Actions', exact: true }).click()
    await page.getByRole('menuitem', { name: 'SSH', exact: true }).click()

    await page.waitForURL(/\/devices\/\d+\/ssh$/, { timeout: 10_000 })
    const pageStyle = () =>
      page.evaluate(() => {
        const html = getComputedStyle(document.documentElement)
        const title = getComputedStyle(document.querySelector('h1')!)
        return [html.fontFamily, html.lineHeight, title.fontSize, title.fontWeight].join('|')
      })
    // Opening SSH loads a new document, which has no heading until the
    // session is fetched.
    await expect(page.getByRole('heading', { level: 1, name: 'SSH', exact: true })).toBeVisible()
    const styleBeforeSSH = await pageStyle()
    await connect(page)

    await page.keyboard.type('echo browser-ssh-ok')
    await page.keyboard.press('Enter')
    await expect(page.locator('.xterm-rows')).toContainText('browser-ssh-ok', { timeout: 10_000 })

    // The terminal's stylesheet must not restyle the console around it.
    expect(await pageStyle()).toBe(styleBeforeSSH)

    expect(telemetry).toEqual([])
  } finally {
    await removeDevbox(server)
    await putPolicy(page, original)
  }
})

// A finished session must not leave the browser's tailnet client running:
// it would keep polling headscale for as long as the tab stays open.
test('the browser node goes away when the SSH session ends', async ({ page, account }) => {
  test.setTimeout(3 * 60_000)
  await ensureDevboxImage()

  const suffix = randomBytes(3).toString('hex')
  const server = `ownscale-e2e-websh-${suffix}`
  const hostname = `websh-${suffix}`
  const original = await getPolicy(page)
  const ended = page.getByText('Session ended.', { exact: true })

  try {
    await putPolicy(page, policyWithSSH)
    await startDevbox(server, account.org, hostname)

    const before = new Set((await consoleNodes(page)).map((m) => m.id))
    await openTerminal(page, hostname)
    const mine = async () => (await consoleNodes(page)).filter((m) => !before.has(m.id))
    const nodes = await mine()
    expect(nodes).toHaveLength(1)

    // A second tab keeps the session open while the devices list shows its node.
    const list = await page.context().newPage()
    await list.goto('/devices')
    const sshRow = list
      .getByRole('row')
      .filter({ has: list.getByText(nodes[0].givenName, { exact: true }) })
    const badge = sshRow.getByRole('link', { name: 'SSH node', exact: true })
    await expect(badge).toBeVisible({ timeout: 30_000 })
    await expect(badge).toHaveAttribute('href', /\/docs\/reference\/node-types\/#ssh-node$/)
    await expect(sshRow.getByRole('link', { name: 'Ephemeral', exact: true })).toBeVisible()
    // Only ending the session makes sense for the browser's node.
    await sshRow.getByRole('button', { name: 'Actions', exact: true }).click()
    for (const name of ['SSH', 'Edit device name', 'Edit ACL tags', 'Edit route settings']) {
      await expect(list.getByRole('menuitem', { name, exact: true })).toBeDisabled()
    }
    await expect(list.getByRole('menuitem', { name: 'Expire session', exact: true })).toBeEnabled()
    await expect(list.getByRole('menuitem', { name: 'Remove', exact: true })).toBeEnabled()
    await list.keyboard.press('Escape')
    // The devbox joined with an ephemeral key too, but isn't a browser node.
    const devbox = list.getByRole('row').filter({ has: list.getByText(hostname, { exact: true }) })
    await expect(devbox.getByRole('link', { name: 'Ephemeral', exact: true })).toHaveAttribute(
      'href',
      /\/docs\/reference\/node-types\/#ephemeral-device$/,
    )
    await expect(devbox.getByRole('link', { name: 'SSH node' })).toHaveCount(0)
    await list.close()

    await page.bringToFront()
    await page.keyboard.type('exit')
    await page.keyboard.press('Enter')
    await expect(ended).toBeVisible({ timeout: 15_000 })
    await expect.poll(mine, { timeout: 15_000 }).toEqual([])

    // Losing the node mid-session ends it too, instead of logging in again
    // with the spent key.
    await page.getByRole('button', { name: 'Reconnect' }).click()
    await connect(page)
    const [node] = await mine()
    expect(node).toBeDefined()
    const res = await page.request.delete(`/api/machines/${node.id}`)
    expect(res.ok(), await res.text()).toBe(true)
    await expect(ended).toBeVisible({ timeout: 30_000 })
    await expect(page.getByText('tailnet session ended')).toBeVisible()
    await page.waitForTimeout(5_000)
    expect(await mine()).toEqual([])
  } finally {
    await removeDevbox(server)
    await putPolicy(page, original)
  }
})
