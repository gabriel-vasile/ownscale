import { useEffect, useState } from 'react'
import { useConfirm } from '../lib/confirm'
import { useAuth } from '../authContext'
import { deleteAccount, errorMessage, logout } from '../api'
import { usePageTitle } from '../hooks/usePageTitle'
import { ErrorAlert } from '../components/ui'
import Logo from '../components/Logo'

// approvalPollMs is how often the session is re-read, so the console opens
// as soon as an admin approves.
const approvalPollMs = 10_000

// PendingApproval replaces the console for a user who joined through
// auto-join and waits for an admin's approval.
export default function PendingApproval() {
  usePageTitle('Waiting for approval')
  const { user, refresh } = useAuth()
  const confirm = useConfirm()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const timer = setInterval(() => void refresh(), approvalPollMs)
    return () => clearInterval(timer)
  }, [refresh])

  const run = async (fn: () => Promise<void>) => {
    setError(null)
    setBusy(true)
    try {
      await fn()
    } catch (err) {
      setError(errorMessage(err))
      setBusy(false)
    }
  }

  const handleNewOrg = async () => {
    const ok = await confirm({
      title: 'Create your own organization instead?',
      consequences: ['This account is deleted; sign up again to get a new organization.'],
      confirmLabel: 'Continue',
    })
    if (!ok) return
    await run(async () => {
      await deleteAccount()
      window.location.assign('/signup?next=%2Fnew-org')
    })
  }

  return (
    <div className="hero min-h-screen bg-base-200">
      <div className="hero-content w-full text-center">
        <div className="w-full max-w-md">
          <h1 className="text-2xl font-bold mb-2 inline-flex items-center gap-2.5">
            <Logo className="size-7" />
            Ownscale
          </h1>
          <p className="mb-6 text-base-content/70">
            You signed in as {user?.Email} and joined the organization for{' '}
            {user?.JoinKey || 'your company'}. An admin needs to approve you before you can use it.
          </p>
          <ErrorAlert error={error} />
          <div className="flex flex-col gap-2">
            <button
              type="button"
              className="btn btn-outline"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  await logout()
                  await refresh()
                })
              }
            >
              Sign out
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              disabled={busy}
              onClick={() => void handleNewOrg()}
            >
              Not your team? Create your own organization
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
