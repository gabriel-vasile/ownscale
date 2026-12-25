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
  const { user, organization, refresh } = useAuth()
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

  const handleDeleteAccount = async () => {
    const ok = await confirm({
      title: 'Delete your account?',
      consequences: [
        'Your request to join is withdrawn. Sign in again to create your own organization or ask again.',
      ],
      confirmLabel: 'Delete my account',
    })
    if (!ok) return
    await run(async () => {
      await deleteAccount()
      window.location.assign('/login')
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
            You signed in as {user?.Email} and asked to join{' '}
            <span className="inline-block max-w-full break-words">
              <span className="font-mono">{organization?.Domain}</span>.
            </span>{' '}
            An admin needs to approve you before you can use it.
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
              onClick={() => void handleDeleteAccount()}
            >
              Delete my account
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
