import { useEffect, useState, type ReactNode } from 'react'
import { AuthContext } from './authContext'
import {
  ApiError,
  errorMessage,
  getSession,
  UNAUTHORIZED_EVENT,
  type Organization,
  type User,
} from './api'
import { clearRenameDismissal } from './lib/renameDismissal'

// pendingPollMs is how often the session is re-read while the organization
// isn't active, so its status doesn't stay stale.
const pendingPollMs = 3_000

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [organization, setOrganization] = useState<Organization | null>(null)
  const [version, setVersion] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  // Only the first load sets loading: RequireAuth swaps the whole layout for
  // a spinner while it's set.
  const refresh = async () => {
    setError(null)
    try {
      const { user, organization, version } = await getSession()
      setUser(user)
      setVersion(version)
      setOrganization(organization)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        // A rename dismissal lasts until the next login.
        clearRenameDismissal()
        setUser(null)
        setOrganization(null)
      } else {
        setError(errorMessage(err))
      }
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    // Initial session fetch from the server; setState happens after the
    // await inside refresh, not synchronously, so this is a safe mount effect.
    // oxlint-disable-next-line react/set-state-in-effect
    void refresh()
  }, [])

  // Sleeping orgs stay that way until their next use, so there's nothing to
  // wait for.
  const pending =
    organization != null && organization.Status !== 'active' && organization.Status !== 'sleeping'
  useEffect(() => {
    if (!pending) return
    const timer = setInterval(() => void refresh(), pendingPollMs)
    return () => clearInterval(timer)
  }, [pending])

  // A 401 on any other API call means the session expired mid-page; clear it
  // here so RequireAuth's existing "no user -> redirect to /login" logic
  // kicks in, instead of leaving stale user state around.
  useEffect(() => {
    const onUnauthorized = () => {
      clearRenameDismissal()
      setUser(null)
      setOrganization(null)
    }
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
  }, [])

  return (
    <AuthContext.Provider value={{ user, organization, version, loading, error, refresh }}>
      {children}
    </AuthContext.Provider>
  )
}
