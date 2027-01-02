import { RelativeTime } from '../components/RelativeTime'
import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { errorMessage, listAuthKeys, revokeAuthKey, type PreAuthKey } from '../api'
import { usePageTitle } from '../hooks/usePageTitle'
import { useConfirm } from '../lib/confirm'
import CreateAuthKeyDialog from '../components/CreateAuthKeyDialog'
import { ErrorAlert, PageHeader, TagBadge } from '../components/ui'
import { docPageURL } from '../lib/faq'

const TAG_ONLY = '__tag_only__'

// isExpired uses the server's verdict on the expiration rather than
// comparing it with this browser's clock, which may be off.
function isExpired(k: PreAuthKey): boolean {
  return (k.used && !k.reusable) || k.expired || k.revoked
}

function isActive(k: PreAuthKey): boolean {
  return !isExpired(k)
}

function aclTags(k: PreAuthKey): string[] {
  return k.aclTags ?? []
}

function matchesStatus(k: PreAuthKey, status: string): boolean {
  switch (status) {
    case 'active':
      return isActive(k)
    case 'expired':
      return isExpired(k)
    case 'reusable':
      return k.reusable
    case 'ephemeral':
      return k.ephemeral
    default:
      return true
  }
}

function matchesUser(k: PreAuthKey, userFilter: string): boolean {
  if (!userFilter) return true
  if (userFilter === TAG_ONLY) return k.user == null
  return k.user?.name === userFilter
}

export default function PreAuthKeys() {
  usePageTitle('Pre-auth Keys')
  const [searchParams, setSearchParams] = useSearchParams()
  const userFilter = searchParams.get('user') ?? ''
  const status = searchParams.get('status') ?? ''
  const filtered = userFilter !== '' || status !== ''

  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: ['authKeys'], queryFn: ({ signal }) => listAuthKeys(signal) })
  const authKeys = query.data?.authKeys ?? []
  const users = query.data?.users ?? []
  const assignableUsers = query.data?.assignableUsers ?? []
  const canManage = query.data?.canManage ?? false
  // Without data the page has nothing to show but the error.
  const failed = query.data == null && query.error != null
  const [actionError, setActionError] = useState<string | null>(null)
  const error = actionError ?? (query.error ? errorMessage(query.error) : null)
  const reload = () => {
    setActionError(null)
    void queryClient.invalidateQueries({ queryKey: ['authKeys'] })
  }
  const [creating, setCreating] = useState(false)

  const updateFilter = (key: string, value: string) => {
    const next = new URLSearchParams(searchParams)
    if (value) next.set(key, value)
    else next.delete(key)
    setSearchParams(next, { replace: true })
  }

  const visible = authKeys.filter((k) => matchesUser(k, userFilter) && matchesStatus(k, status))

  return (
    <>
      <PageHeader
        title="Pre-auth Keys"
        subtitle={`${authKeys.length} auth ${authKeys.length === 1 ? 'key' : 'keys'}`}
      >
        <button type="button" className="btn btn-sm btn-primary" onClick={() => setCreating(true)}>
          Create pre-auth key
        </button>
      </PageHeader>

      <ErrorAlert error={error} />

      {!failed && (
        <>
          <p className="text-sm opacity-60 mb-4">
            Pre-authentication keys let a new device join this tailnet without an interactive login.{' '}
            <a
              className="link"
              href={docPageURL('reference/terminology', 'auth-key')}
              target="_blank"
              rel="noreferrer"
            >
              Learn more
            </a>
            .
          </p>

          <form className="flex flex-wrap gap-2 mb-4" onSubmit={(e) => e.preventDefault()}>
            <select
              className="select select-bordered select-sm"
              value={userFilter}
              onChange={(e) => updateFilter('user', e.target.value)}
            >
              <option value="">All users</option>
              {canManage && <option value={TAG_ONLY}>Tag Only</option>}
              {users.map((u) => (
                <option key={u.id} value={u.name}>
                  {u.name}
                </option>
              ))}
            </select>
            <select
              className="select select-bordered select-sm"
              value={status}
              onChange={(e) => updateFilter('status', e.target.value)}
            >
              <option value="">Any status</option>
              <option value="active">Active</option>
              <option value="expired">Used / Expired / Revoked</option>
              <option value="reusable">Reusable</option>
              <option value="ephemeral">Ephemeral</option>
            </select>
            {filtered && (
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => setSearchParams({}, { replace: true })}
              >
                Clear
              </button>
            )}
          </form>

          <div className="card bg-base-100 shadow">
            <div className="card-body p-0">
              {visible.length > 0 ? (
                <div className="@4xl:overflow-x-auto">
                  <table className="table table-stack">
                    <thead>
                      <tr>
                        <th>Key</th>
                        <th>User</th>
                        <th>Tags</th>
                        <th>Reusable</th>
                        <th>Ephemeral</th>
                        <th>Expiration</th>
                        <th className="text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {visible.map((k) => (
                        <AuthKeyRow
                          key={k.id}
                          authKey={k}
                          onChange={reload}
                          onError={setActionError}
                        />
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="p-8 text-center opacity-60">
                  {filtered
                    ? 'No pre-auth keys match the current filters.'
                    : 'No pre-auth keys yet.'}
                </div>
              )}
            </div>
          </div>
        </>
      )}

      {creating && (
        <CreateAuthKeyDialog
          onClose={() => setCreating(false)}
          users={assignableUsers}
          canManage={canManage}
          onCreated={reload}
        />
      )}
    </>
  )
}

function AuthKeyRow({
  authKey: k,
  onChange,
  onError: reportError,
}: {
  authKey: PreAuthKey
  onChange: () => void
  onError: (message: string) => void
}) {
  const confirm = useConfirm()
  const onError = (err: unknown) => reportError(errorMessage(err))
  const revoke = useMutation({
    mutationFn: () => revokeAuthKey(k.id),
    onSuccess: onChange,
    onError,
  })
  const expired = isExpired(k)

  const handleRevoke = async () => {
    const ok = await confirm({
      title: 'Revoke pre-auth key',
      consequences: [
        'It will no longer be usable to register new devices.',
        "Devices that joined with it stay. This can't be undone.",
      ],
      confirmLabel: 'Revoke key',
      tone: 'danger',
    })
    if (ok) revoke.mutate()
  }

  return (
    <tr>
      <td className="font-mono text-sm whitespace-nowrap">{k.key}</td>
      <td data-label="User" className="@4xl:whitespace-nowrap">
        {k.user?.name ?? <span className="opacity-60">(Tag Only)</span>}
      </td>
      <td data-label="Tags" className={aclTags(k).length === 0 ? '@max-4xl:hidden' : ''}>
        <div className="flex flex-wrap gap-1">
          {aclTags(k).map((t) => (
            <TagBadge key={t} tag={t} />
          ))}
        </div>
      </td>
      <td data-label="Reusable">{k.reusable ? 'Yes' : 'No'}</td>
      <td data-label="Ephemeral">{k.ephemeral ? 'Yes' : 'No'}</td>
      <td data-label="Expiration" className="whitespace-nowrap">
        {k.revoked ? (
          <span className="badge badge-error badge-sm">Revoked</span>
        ) : expired ? (
          <span className="badge badge-error badge-sm">Expired</span>
        ) : k.expiration ? (
          <RelativeTime value={k.expiration} />
        ) : (
          '—'
        )}
      </td>
      <td className="@4xl:text-right @4xl:whitespace-nowrap">
        <button
          type="button"
          className="btn btn-sm btn-ghost text-error @max-4xl:-ml-3"
          disabled={k.revoked || revoke.isPending}
          onClick={() => void handleRevoke()}
        >
          Revoke
        </button>
      </td>
    </tr>
  )
}
