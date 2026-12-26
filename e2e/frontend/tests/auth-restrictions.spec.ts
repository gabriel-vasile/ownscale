import { expect, test } from './support/account'
import { retryUntil } from './support/retry'

test('editing and saving the OIDC allowlist and notes round-trips', async ({ page }) => {
  test.setTimeout(120_000)
  await page.goto('/auth-restrictions')
  await expect(page.getByRole('heading', { name: 'Authentication Restrictions' })).toBeVisible()

  const domainsInput = page.getByPlaceholder('example.com', { exact: true })
  const notes = page.getByPlaceholder(/why these restrictions were chosen/)
  const saveButton = page.getByRole('button', { name: 'Save' })
  const marker = `e2e-${Date.now()}`
  const domain = `${marker}.example`
  const originalNotes = await notes.inputValue()

  await domainsInput.fill(domain)
  await domainsInput.press('Enter')
  await notes.fill(`${originalNotes}\n${marker}\n`)
  await expect(saveButton).toBeEnabled()

  // The save is verified against the persisted content after a reload
  // (not the transient "saved" banner) -- see support/retry.ts for why.
  await retryUntil(
    page,
    async () => {
      await saveButton.click()
    },
    async () => {
      await page.reload()
      await expect(page.getByText(domain)).toBeVisible({ timeout: 8_000 })
      await expect(notes).toContainText(marker, { timeout: 8_000 })
    },
  )

  // Restore the original allowlist and notes so repeat local runs (and
  // other specs) aren't left with an ever-growing pile of e2e markers.
  await retryUntil(
    page,
    async () => {
      await page.getByRole('button', { name: `Remove ${domain}` }).click()
      await notes.fill(originalNotes)
      await saveButton.click()
    },
    async () => {
      await page.reload()
      await expect(page.getByText(domain)).not.toBeVisible({ timeout: 8_000 })
      await expect(notes).not.toContainText(marker, { timeout: 8_000 })
    },
  )
})

test('invalid domains and users are rejected with a message', async ({ page }) => {
  await page.goto('/auth-restrictions')
  await expect(page.getByRole('heading', { name: 'Authentication Restrictions' })).toBeVisible()

  const domainsInput = page.getByPlaceholder('example.com', { exact: true })
  const usersInput = page.getByPlaceholder('alice@example.com')
  const saveButton = page.getByRole('button', { name: 'Save' })
  const before = await (await page.request.get('/api/auth-restrictions')).json()

  await domainsInput.fill('not a domain!')
  await domainsInput.press('Enter')
  await saveButton.click()
  await expect(page.getByText('invalid email domain "not a domain!"')).toBeVisible()
  await page.getByRole('button', { name: 'Remove not a domain!' }).click()

  await usersInput.fill('not-an-email')
  await usersInput.press('Enter')
  await saveButton.click()
  await expect(page.getByText('invalid email address "not-an-email"')).toBeVisible()
  await page.getByRole('button', { name: 'Remove not-an-email' }).click()

  const after = await (await page.request.get('/api/auth-restrictions')).json()
  expect(after).toEqual(before)
})
