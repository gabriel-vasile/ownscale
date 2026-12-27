import type { Browser, Page } from '@playwright/test'
import { baseURL, localTLS } from '../connectivity/environment'
import { expect, submitSignIn } from './account'

// newPage opens a page in its own logged-out browser context.
export async function newPage(browser: Browser): Promise<Page> {
  const context = await browser.newContext({
    baseURL,
    storageState: { cookies: [], origins: [] },
    ignoreHTTPSErrors: localTLS,
  })
  return context.newPage()
}

// waitForLanding waits until page's login flow ends, wherever that is.
export async function waitForLanding(page: Page): Promise<void> {
  await page.waitForURL((url) => url.origin === baseURL && !url.pathname.startsWith('/auth/'), {
    timeout: 30_000,
  })
}

// submitAndLand signs page in as email through Dex and waits until the login
// flow ends.
export async function submitAndLand(page: Page, email: string): Promise<void> {
  await submitSignIn(page, email)
  await waitForLanding(page)
}

export async function orgDomain(page: Page): Promise<string> {
  const session = await page.request.get('/api/session').then((r) => r.json())
  return session.organization.Domain
}

interface MemberList {
  canManage: boolean
  callerId: string
  members: { id: string; role: string }[]
}

// deleteAccounts deletes the account each page is signed in to, if any.
// Managers remove everybody else first: suspended members can't delete their
// own account, and an owner can only be deleted once alone.
export async function deleteAccounts(pages: Page[]): Promise<void> {
  for (const page of pages) {
    const res = await page.request.get('/api/members')
    if (!res.ok()) continue
    const { canManage, callerId, members } = (await res.json()) as MemberList
    if (!canManage) continue
    for (const m of members)
      if (m.id !== callerId && m.role !== 'owner') await page.request.delete(`/api/members/${m.id}`)
  }
  for (const page of pages) {
    const res = await page.request.delete('/api/account')
    // 401: there is no account.
    expect([200, 204, 401], `DELETE /api/account: HTTP ${res.status()}`).toContain(res.status())
  }
}
