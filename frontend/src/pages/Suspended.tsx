import { useEffect, useState } from 'react'
import { useAuth } from '../authContext'
import { errorMessage, logout } from '../api'
import { usePageTitle } from '../hooks/usePageTitle'
import { ErrorAlert } from '../components/ui'
import Logo from '../components/Logo'

// restorePollMs is how often the session is re-read, so the console opens
// as soon as an admin restores the user.
const restorePollMs = 10_000

// Suspended replaces the console for a suspended user.
export default function Suspended() {
  usePageTitle('Account suspended')
  const { user, organization, refresh } = useAuth()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const timer = setInterval(() => void refresh(), restorePollMs)
    return () => clearInterval(timer)
  }, [refresh])

  const signOut = async () => {
    setError(null)
    setBusy(true)
    try {
      await logout()
      await refresh()
    } catch (err) {
      setError(errorMessage(err))
      setBusy(false)
    }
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
            Your account {user?.Email} is suspended in{' '}
            <span className="inline-block max-w-full break-words">
              <span className="font-mono">{organization?.Domain}</span>.
            </span>{' '}
            Your devices were logged out. After an admin of this organization restores you, sign in
            on each of them again.
          </p>
          <ErrorAlert error={error} />
          <button
            type="button"
            className="btn btn-outline w-full"
            disabled={busy}
            onClick={() => void signOut()}
          >
            Sign out
          </button>
        </div>
      </div>
    </div>
  )
}
