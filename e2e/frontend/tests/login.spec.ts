import { dexPassword, dismissRename, expect, test } from './support/account'

// This spec drives the real SSO login/logout flow itself, so it can't
// reuse the "chromium" project's cached storageState (see
// playwright.config.ts) -- it needs to start every test unauthenticated.
test.use({ storageState: { cookies: [], origins: [] } })

test('signing in via SSO reaches the app, and logout returns to /login', async ({
  page,
  account,
}) => {
  // Provisioning a brand-new organization can take longer than Playwright's
  // default 30s test timeout on a completely fresh dev-up stack.
  test.setTimeout(90_000)

  await page.goto('/login')
  await expect(page.getByRole('heading', { name: 'Ownscale' })).toBeVisible()

  await page.getByRole('link', { name: 'Sign in with SSO' }).click()
  await page.locator('#login').fill(account.email)
  await page.locator('#password').fill(dexPassword)
  await page.locator('#submit-login').click()

  await dismissRename(page, 5_000)

  await page.getByRole('button', { name: 'Logout' }).click()
  await expect(page).toHaveURL(/\/login/)
})

test('an unauthenticated visit to a protected page redirects to /login', async ({ page }) => {
  await page.goto('/devices')
  await expect(page).toHaveURL(/\/login\?next=%2Fdevices/)
})
