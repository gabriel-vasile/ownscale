import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  completePendingSignUp,
  errorMessage,
  getPendingSignUp,
  isPasskeyEmail,
  type PendingSignUpOwner,
  type SignUpChoice,
} from '../api'
import { usePageTitle } from '../hooks/usePageTitle'
import { ErrorAlert, PageSpinner } from '../components/ui'

// ownerLabel names an owner. Names are self-chosen, so it says when nothing
// backs up who they are.
function ownerLabel(o: PendingSignUpOwner): string {
  if (isPasskeyEmail(o.email)) return `${o.name} (passkey account, identity not verified)`
  const label = o.name ? `${o.name} <${o.email}>` : o.email
  return o.emailVerified ? label : `${label} (email not verified)`
}

// JoinOrganization is the /join page: a new sign-up whose company has an
// organization with auto-join chooses between it and their own. No account
// exists until they do.
export default function JoinOrganization() {
  usePageTitle('Join organization')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { data: signUp, error: loadError } = useQuery({
    queryKey: ['pendingSignUp'],
    queryFn: ({ signal }) => getPendingSignUp(signal),
    retry: false,
    refetchOnWindowFocus: false,
  })

  if (!signUp && !loadError) {
    return <PageSpinner fullScreen />
  }

  const choose = async (choice: SignUpChoice) => {
    setError(null)
    setBusy(true)
    try {
      await completePendingSignUp(choice)
      // A full navigation, so the session is read again.
      window.location.assign('/')
    } catch (err) {
      setError(errorMessage(err))
      setBusy(false)
    }
  }

  return (
    <div className="hero min-h-screen bg-base-200">
      <div className="hero-content w-full">
        <div className="card bg-base-100 border border-base-300 w-full max-w-md">
          <div className="card-body">
            <h1 className="text-2xl font-semibold">Join your company&rsquo;s organization?</h1>

            <ErrorAlert error={error ?? (loadError ? errorMessage(loadError) : null)} />

            {signUp && (
              <>
                <p className="text-sm text-base-content/70">
                  An organization on this server accepts people from {signUp.company}.
                </p>
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
                  <dt className="text-base-content/60">Organization</dt>
                  <dd className="font-mono break-all">{signUp.organizationDomain}</dd>
                  {signUp.owners.length > 0 && (
                    <>
                      <dt className="text-base-content/60">Owner</dt>
                      <dd className="break-words min-w-0">
                        {signUp.owners.map(ownerLabel).join(', ')}
                      </dd>
                    </>
                  )}
                  <dt className="text-base-content/60">You</dt>
                  <dd className="break-all">{signUp.email}</dd>
                </dl>
                <p className="text-sm text-base-content/70">
                  Its admins control the network your devices join, including who can reach them.
                  Only join if you recognize the owner.
                  {signUp.approved && ' Your company already approved you.'}
                </p>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy}
                  onClick={() => void choose('join')}
                >
                  {signUp.approved ? 'Join' : 'Request to join'}
                </button>
                <button
                  type="button"
                  className="btn btn-outline"
                  disabled={busy}
                  onClick={() => void choose('new-org')}
                >
                  Create my own organization
                </button>
              </>
            )}
            <a href="/login" className="link link-primary text-sm text-center mt-2">
              {signUp ? 'Use a different account' : 'Sign in again'}
            </a>
          </div>
        </div>
      </div>
    </div>
  )
}
