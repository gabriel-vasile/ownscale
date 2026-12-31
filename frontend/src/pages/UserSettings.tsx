import { RelativeTime } from '../components/RelativeTime'
import { KeyRound, Trash2, UserX } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  listPasskeys,
  listMembers,
  deleteAccount,
  deletePasskey,
  errorMessage,
  getAuthProviders,
  isPasskeyEmail,
  loginServerURL,
  passkeyAddBegin,
  passkeyAddFinish,
  type Passkey,
} from '../api'
import { createPasskey, browserSupportsWebAuthn } from '../lib/webauthn'
import { usePageTitle } from '../hooks/usePageTitle'
import { useConfirm } from '../lib/confirm'
import { useAuth } from '../authContext'
import Modal from '../components/Modal'
import { CopyIcon } from '../components/CopyButton'
import { signInMethod } from '../lib/signInMethods'
import { ErrorAlert, PageHeader } from '../components/ui'

export default function UserSettings() {
  usePageTitle('User settings')

  return (
    <>
      <PageHeader title="User settings" />

      <AccountCard />
      <PasskeysCard />
      <DeleteAccountCard />
    </>
  )
}

// AccountCard shows who's signed in and the organization's login server.
function AccountCard() {
  const { user, organization } = useAuth()
  if (!user) return null
  const method = signInMethod(user.Provider)
  const loginServer = organization ? loginServerURL(organization) : ''

  return (
    <div className="card bg-base-100 shadow">
      <div className="card-body">
        <h2 className="card-title">Account</h2>
        <dl className="mt-2 grid grid-cols-1 gap-x-6 gap-y-3 sm:grid-cols-[max-content_1fr]">
          <dt className="text-sm opacity-60">Name</dt>
          <dd>{user.Name || '—'}</dd>

          <dt className="text-sm opacity-60">Email</dt>
          <dd className="break-all">{isPasskeyEmail(user.Email) ? '—' : user.Email}</dd>

          <dt className="text-sm opacity-60">Sign-in method</dt>
          <dd className="flex items-center gap-1.5">
            {method && <method.Icon className="size-4" />}
            {method?.label ?? user.Provider}
          </dd>

          {loginServer && (
            <>
              <dt className="text-sm opacity-60">Login server</dt>
              <dd>
                <div className="flex items-center gap-1">
                  <code className="font-mono text-sm break-all">{loginServer}</code>
                  <CopyIcon text={loginServer} label="login server" />
                </div>
              </dd>
            </>
          )}
        </dl>
      </div>
    </div>
  )
}

function PasskeysCard() {
  const confirm = useConfirm()
  const supported = browserSupportsWebAuthn()
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: ['passkeys'], queryFn: ({ signal }) => listPasskeys(signal) })
  const passkeys = query.data?.passkeys ?? []
  const reload = () => queryClient.invalidateQueries({ queryKey: ['passkeys'] })
  // authProviders?.passkey defaults to true while loading, so the button
  // doesn't flash away for the common case where passkeys are enabled.
  const { data: authProviders } = useQuery({
    queryKey: ['authProviders'],
    queryFn: getAuthProviders,
    retry: false,
  })
  const { user } = useAuth()
  const isPasskeyAccount = user?.Provider === 'passkey'
  const canAdd = isPasskeyAccount && supported && authProviders?.passkey !== false
  const onlyPasskey =
    isPasskeyAccount && authProviders?.passkey !== false && passkeys.length === 1
      ? passkeys[0]
      : null

  const add = useMutation({
    mutationFn: async (name: string) => {
      const options = await passkeyAddBegin(name)
      await passkeyAddFinish(await createPasskey(options))
    },
    onSuccess: reload,
  })
  const remove = useMutation({ mutationFn: (p: Passkey) => deletePasskey(p.id), onSuccess: reload })
  const busy = add.isPending || remove.isPending
  const failure = add.error ?? remove.error ?? query.error
  const error = failure ? errorMessage(failure) : null

  const [naming, setNaming] = useState(false)

  const handleAdd = (name: string) => {
    setNaming(false)
    remove.reset()
    add.mutate(name)
  }

  const handleDelete = async (p: Passkey) => {
    const ok = await confirm({
      title: `Delete the passkey "${p.name}"?`,
      consequences: [
        ...(isPasskeyAccount ? ["You won't be able to sign in with it anymore."] : []),
        "This can't be undone.",
      ],
      confirmLabel: 'Delete passkey',
      tone: 'danger',
    })
    if (!ok) return
    add.reset()
    remove.mutate(p)
  }

  // Other accounts may still have passkeys from when they could add them.
  if (!isPasskeyAccount && passkeys.length === 0) return null

  return (
    <div className="card bg-base-100 shadow mt-6">
      <div className="card-body">
        {naming && <PasskeyNameDialog onClose={() => setNaming(false)} onSubmit={handleAdd} />}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="card-title">Passkeys</h2>
            <p className="text-sm opacity-60 -mt-1">
              {isPasskeyAccount
                ? 'Passkeys let you sign in to the console without a password, using your device’s biometrics or security key.'
                : 'These passkeys no longer work, because your account signs in another way. You can delete them.'}
            </p>
          </div>
          {canAdd && (
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={busy}
              onClick={() => setNaming(true)}
            >
              <KeyRound className="size-3.5" aria-hidden="true" />
              Add a passkey
            </button>
          )}
        </div>

        <ErrorAlert error={error} />

        {onlyPasskey && (
          <div className={`alert mt-2 ${onlyPasskey.synced ? 'alert-info' : 'alert-warning'}`}>
            <span>
              You only have one passkey. If you lose it, you can&rsquo;t get back into your account.
              Add another on a different device, security key or password manager.
            </span>
          </div>
        )}

        {isPasskeyAccount && !supported && (
          <div className="alert alert-warning mt-2">
            <span>This browser doesn&rsquo;t support passkeys.</span>
          </div>
        )}

        {passkeys.length > 0 ? (
          <div className="@4xl:overflow-x-auto mt-2">
            <table className="table table-stack [--stack-pad:0px]">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Created</th>
                  <th>Last used</th>
                  <th className="text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {passkeys.map((p) => (
                  <tr key={p.id}>
                    <td>{p.name || 'Passkey'}</td>
                    <td data-label="Created" className="whitespace-nowrap">
                      <RelativeTime value={p.createdAt} />
                    </td>
                    <td data-label="Last used" className="whitespace-nowrap">
                      {p.lastUsedAt ? <RelativeTime value={p.lastUsedAt} /> : '—'}
                    </td>
                    <td className="@4xl:text-right @4xl:whitespace-nowrap">
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost text-error @max-4xl:-ml-3"
                        disabled={busy}
                        onClick={() => void handleDelete(p)}
                      >
                        <Trash2 className="size-3.5" aria-hidden="true" />
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-8 text-center opacity-60">No passkeys yet.</div>
        )}
      </div>
    </div>
  )
}

// DeleteAccountCard lets the user delete their own account. Owners must
// first hand over or empty the organization, which the server enforces too;
// the last member's deletion deletes the organization.
function DeleteAccountCard() {
  const confirm = useConfirm()
  const { refresh } = useAuth()
  const members = useQuery({ queryKey: ['members'], queryFn: ({ signal }) => listMembers(signal) })
  const remove = useMutation({ mutationFn: deleteAccount, onSuccess: () => void refresh() })
  const isOwner = members.data?.callerRole === 'owner'
  const ownerWithMembers = isOwner && (members.data?.members.length ?? 0) > 1
  const deletesOrg = isOwner && !ownerWithMembers
  const failure = remove.error ?? members.error
  const error = failure ? errorMessage(failure) : null

  const handleDelete = async () => {
    const ok = await confirm({
      title: 'Delete your account?',
      consequences: deletesOrg
        ? [
            "You're the last member, so the whole organization is deleted.",
            'All its devices, including tagged ones, are removed from the tailnet.',
            'Its settings, funnels and your passkeys are deleted.',
            "This can't be undone.",
          ]
        : [
            'All your devices are removed from the tailnet.',
            'Your passkeys are deleted.',
            "This can't be undone.",
          ],
      confirmLabel: 'Delete account',
      tone: 'danger',
    })
    if (ok) remove.mutate()
  }

  return (
    <div className="card bg-base-100 shadow mt-6">
      <div className="card-body">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="card-title">Delete account</h2>
            <p className="text-sm opacity-60 -mt-1">
              {deletesOrg
                ? "Permanently delete your account and this organization, since you're its last member."
                : 'Permanently delete your account and remove your devices from the tailnet.'}
            </p>
          </div>
          <button
            type="button"
            className="btn btn-sm btn-error"
            disabled={!members.data || ownerWithMembers || remove.isPending}
            onClick={() => void handleDelete()}
          >
            <UserX className="size-3.5" aria-hidden="true" />
            Delete account
          </button>
        </div>

        {ownerWithMembers && (
          <div className="alert alert-info mt-2">
            <span>
              You own this organization and it still has other members. Before deleting your
              account, either transfer ownership to another member or remove all other members on
              the{' '}
              <Link to="/users" className="link">
                Users
              </Link>{' '}
              page.
            </span>
          </div>
        )}

        <ErrorAlert error={error} />
      </div>
    </div>
  )
}

// PasskeyNameDialog asks for a name for a new passkey before creating it.
function PasskeyNameDialog({
  onClose,
  onSubmit,
}: {
  onClose: () => void
  onSubmit: (name: string) => void
}) {
  const [name, setName] = useState('Passkey')
  return (
    <Modal open onClose={onClose} title="Add a passkey">
      <form
        onSubmit={(e) => {
          e.preventDefault()
          onSubmit(name.trim())
        }}
      >
        <fieldset className="fieldset">
          <legend className="fieldset-legend">Name</legend>
          <input
            type="text"
            className="input input-bordered w-full"
            placeholder="MacBook Touch ID"
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoFocus
          />
        </fieldset>
        <div className="modal-action">
          <button type="submit" className="btn btn-primary">
            <KeyRound className="size-3.5" aria-hidden="true" />
            Add passkey
          </button>
          <button type="button" className="btn btn-ghost" onClick={onClose}>
            Cancel
          </button>
        </div>
      </form>
    </Modal>
  )
}
