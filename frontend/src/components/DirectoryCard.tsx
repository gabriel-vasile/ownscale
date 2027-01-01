import { Copy } from 'lucide-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createDirectoryToken, disconnectDirectory, errorMessage, getDirectory } from '../api'
import { useConfirm } from '../lib/confirm'
import { docPageURL } from '../lib/faq'
import CopyButton, { CopyIcon } from './CopyButton'
import Modal from './Modal'
import { RelativeTime } from './RelativeTime'
import { ErrorAlert } from './ui'

// DirectoryCard connects the company's directory, which adds the people it
// lists and suspends the ones who leave. It's hidden for organizations
// that can't connect one.
export default function DirectoryCard() {
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const directoryQuery = useQuery({
    queryKey: ['directory'],
    queryFn: ({ signal }) => getDirectory(signal),
  })
  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: ['directory'] }),
      queryClient.invalidateQueries({ queryKey: ['members'] }),
      queryClient.invalidateQueries({ queryKey: ['acl'] }),
    ])
  const createToken = useMutation({ mutationFn: createDirectoryToken, onSuccess: refresh })
  const disconnect = useMutation({ mutationFn: disconnectDirectory, onSuccess: refresh })
  const busy = createToken.isPending || disconnect.isPending
  const failure = createToken.error ?? disconnect.error ?? directoryQuery.error
  const directory = directoryQuery.data
  const connected = directory?.connected

  if (!directory?.connected && !directory?.providers.length && !failure) return null

  return (
    <div className="card bg-base-100 shadow mb-8">
      <div className="card-body">
        <h2 className="card-title text-base">Directory sync</h2>
        <p className="text-sm text-base-content/70">
          Connect Okta or Microsoft Entra ID with SCIM. People it lists become members right away,
          and people it deactivates are suspended here. Its groups can be used in the access control
          policy.{' '}
          <a
            className="link"
            href={docPageURL('use-cases/directory-sync')}
            target="_blank"
            rel="noreferrer"
          >
            How to set it up
          </a>
          .
        </p>
        <ErrorAlert error={failure ? errorMessage(failure) : null} />
        {directory && connected ? (
          <>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
              <dt className="text-base-content/60">Login</dt>
              <dd>{connected.label}</dd>
              <dt className="text-base-content/60">SCIM URL</dt>
              <dd className="font-mono break-all">{directory.url}</dd>
              <dt className="text-base-content/60">Last request</dt>
              <dd>
                {directory.lastSyncAt ? (
                  <RelativeTime value={directory.lastSyncAt} />
                ) : (
                  'None yet. Finish the setup in your identity provider.'
                )}
              </dd>
              <dt className="text-base-content/60">People listed</dt>
              <dd>{directory.users}</dd>
            </dl>
            {directory.unmatched.length > 0 && (
              <details className="text-sm">
                <summary className="cursor-pointer">
                  {directory.unmatched.length}{' '}
                  {directory.unmatched.length === 1 ? 'member isn’t' : 'members aren’t'} covered by
                  the directory
                </summary>
                <p className="text-base-content/70 mt-2">
                  It can&apos;t suspend them, because it doesn&apos;t list them.
                </p>
                <ul className="list-disc pl-5 mt-2">
                  {directory.unmatched.map((m) => (
                    <li key={m.id} className="break-all">
                      {m.name ? `${m.name} (${m.email})` : m.email}
                    </li>
                  ))}
                </ul>
              </details>
            )}
            {directory.groups.length > 0 && (
              <details className="text-sm">
                <summary className="cursor-pointer">
                  {directory.groups.length} {directory.groups.length === 1 ? 'group' : 'groups'} for
                  the access control policy
                </summary>
                <ul className="mt-2 max-h-80 overflow-y-auto">
                  {directory.groups.map((g) => (
                    <li key={g.name} className="flex items-center gap-1">
                      <span className="font-mono break-all">{g.name}</span>
                      <CopyIcon text={g.name} label={g.name} />
                      <span className="text-base-content/70 whitespace-nowrap">
                        {g.members} {g.members === 1 ? 'member' : 'members'}
                      </span>
                    </li>
                  ))}
                </ul>
              </details>
            )}
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                className="btn btn-sm btn-outline"
                disabled={busy}
                onClick={async () => {
                  const ok = await confirm({
                    title: 'Replace the SCIM token?',
                    consequences: [
                      'The current token stops working right away.',
                      'Syncing stops until your identity provider has the new one.',
                    ],
                    confirmLabel: 'Replace token',
                    tone: 'danger',
                  })
                  if (ok) createToken.mutate(connected.name)
                }}
              >
                Replace token
              </button>
              <button
                type="button"
                className="btn btn-sm btn-outline btn-error"
                disabled={busy}
                onClick={async () => {
                  const ok = await confirm({
                    title: 'Disconnect the directory?',
                    consequences: [
                      'People who leave your company are no longer suspended here.',
                      'Members it suspended stay suspended until an admin restores them.',
                      'New people are no longer added, and wait for approval when they join.',
                      'Its groups are deleted, so policy rules that use them match nobody.',
                    ],
                    confirmLabel: 'Disconnect',
                    tone: 'danger',
                  })
                  if (ok) disconnect.mutate()
                }}
              >
                Disconnect
              </button>
            </div>
          </>
        ) : (
          directory && (
            <div className="flex flex-wrap gap-2">
              {directory.providers.map((p) => (
                <button
                  key={p.name}
                  type="button"
                  className="btn btn-sm btn-outline"
                  disabled={busy}
                  onClick={() => createToken.mutate(p.name)}
                >
                  Create SCIM token
                  {directory.providers.length > 1 && ` for ${p.label}`}
                </button>
              ))}
            </div>
          )
        )}
      </div>
      {createToken.data && (
        <TokenDialog
          url={createToken.data.url}
          token={createToken.data.token}
          onClose={() => createToken.reset()}
        />
      )}
    </div>
  )
}

function TokenDialog({ url, token, onClose }: { url: string; token: string; onClose: () => void }) {
  const fields = [
    { label: 'SCIM URL', value: url },
    { label: 'Token', value: token },
  ]
  return (
    <Modal open onClose={onClose} title="Connect your identity provider">
      <p className="text-sm opacity-70 mb-4">
        Enter both in your identity provider. The token isn&apos;t shown again.
      </p>
      {fields.map(({ label, value }) => (
        <fieldset key={label} className="fieldset">
          <legend className="fieldset-legend">{label}</legend>
          <div className="join w-full">
            <input
              type="text"
              readOnly
              aria-label={label}
              className="input input-bordered join-item w-full font-mono"
              value={value}
            />
            <CopyButton text={value} className="btn join-item">
              <Copy className="size-3.5" aria-hidden="true" />
              Copy
            </CopyButton>
          </div>
        </fieldset>
      ))}
      <div className="modal-action">
        <button type="button" className="btn" onClick={onClose}>
          Done
        </button>
      </div>
    </Modal>
  )
}
