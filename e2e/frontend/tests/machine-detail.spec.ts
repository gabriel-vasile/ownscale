import { expect, test } from './support/account'
import { registerRealMachine, teardownRealMachine } from './support/realMachine'

test('a device page opens from the list by IPv4 and shows its details', async ({
  page,
  account,
}) => {
  test.setTimeout(120_000)
  const machine = await registerRealMachine(page, account.org)
  try {
    await page.goto('/devices?q=mlc')
    await page
      .getByRole('row')
      .filter({ hasText: machine.hostname })
      .getByRole('link', { name: machine.hostname })
      .click()

    await expect(page).toHaveURL(/\/devices\/100\.\d+\.\d+\.\d+$/)
    await expect(page.getByRole('heading', { name: machine.hostname, exact: true })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Device details' })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Addresses' })).toBeVisible()
    const ip = new URL(page.url()).pathname.split('/').pop()!
    await expect(page.getByText(ip, { exact: true }).first()).toBeVisible()
    await expect(page.getByText('Connected').first()).toBeVisible()

    await expect(page.getByRole('link', { name: 'SSH' })).toHaveAttribute(
      'href',
      /\/devices\/\d+\/ssh$/,
    )

    // Devices register with an expiry.
    await expect(page.getByText('Never expires')).toHaveCount(0)
    await page.getByRole('button', { name: 'Disable key expiry' }).click()
    await page.getByRole('button', { name: 'Disable expiry' }).click()
    await expect(page.getByText('Never expires')).toBeVisible()

    await page.getByRole('button', { name: 'Enable key expiry' }).click()
    await page.getByRole('button', { name: 'Enable expiry' }).click()
    await expect(page.getByRole('button', { name: 'Disable key expiry' })).toBeVisible()
    await expect(page.getByText('Never expires')).toHaveCount(0)

    // Headscale only takes DNS labels; its refusal is shown, not a server error.
    await page.getByRole('button', { name: 'Edit device name' }).click()
    const renameDialog = page.getByRole('dialog')
    await renameDialog.getByRole('textbox').fill('Bad Name_!')
    await renameDialog.getByRole('button', { name: 'Rename' }).click()
    await expect(page.getByText('invalid device name')).toBeVisible()
    await renameDialog.getByRole('button', { name: 'Cancel' }).click()

    await page.goto('/devices/100.64.255.255')
    await expect(page.getByText('Device not found')).toBeVisible()
    await page.goto('/devices/999999/ssh')
    await expect(page.getByText('Device not found')).toBeVisible()
    await expect(page.getByRole('button', { name: 'Connect' })).toHaveCount(0)

    // On a phone the table scrolls, but Actions stays reachable.
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto(`/devices?q=${machine.hostname}`)
    await expect(page.getByRole('button', { name: 'Actions' })).toBeInViewport()
  } finally {
    await teardownRealMachine(machine)
  }
})
