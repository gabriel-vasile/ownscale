import { Copy } from 'lucide-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import {
  createDirectoryToken,
  disconnectDirectory,
  errorMessage,
  getDirectory,
  githubConnectURL,
  syncDirectory,
} from '../api'
import { useConfirm } from '../lib/confirm'
import { docPageURL } from '../lib/faq'
import CopyButton from './CopyButton'
import Modal from './Modal'
import { RelativeTime } from './RelativeTime'
import { ErrorAlert } from './ui'

// GOOGLE_RESULTS explains how connecting Google ended. The keys must match
// the constants in handlers/google_directory.go.
const GOOGLE_RESULTS: Record<string, string> = {
  denied: 'Google wasn’t connected, because access wasn’t given.',
  'wrong-company':
    'That Google account belongs to another company. Use an admin account of the company that can auto-join.',
  'no-access':
    'That Google account can’t list your company’s users. Use an admin account, and check that the Admin SDK API is on.',
  'other-directory': 'Another directory is already connected. Disconnect it first.',
  failed: 'Google couldn’t be connected. Try again.',
}

// DirectoryCard connects the company's directory, which approves the people
// it lists and suspends the ones who leave. It's hidden for organizations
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
    ])
  const createToken = useMutation({ mutationFn: createDirectoryToken, onSuccess: refresh })
  const disconnect = useMutation({ mutationFn: disconnectDirectory, onSuccess: refresh })
  const sync = useMutation({ mutationFn: syncDirectory, onSuccess: refresh })
  const [searchParams] = useSearchParams()
  const result = searchParams.get('directory') ?? ''
  const busy = createToken.isPending || disconnect.isPending || sync.isPending
  const failure = createToken.error ?? disconnect.error ?? sync.error ?? directoryQuery.error
  const directory = directoryQuery.data

  const google = directory?.connected && directory.provider === 'google'
  const github = directory?.connected && directory.provider === 'github'
  const polled = google || github
  const problem = failure
    ? errorMessage(failure)
    : directory?.connected
      ? directory.lastError
      : Object.hasOwn(GOOGLE_RESULTS, result) && GOOGLE_RESULTS[result]

  if (!directory?.connected && !directory?.scim && !directory?.googleDomain && !failure) return null

  return (
    <div className="card bg-base-100 shadow mb-8">
      <div className="card-body">
        <h2 className="card-title text-base">Directory sync</h2>
        <p className="text-sm text-base-content/70">
          {github
            ? 'People who leave the GitHub organization are suspended here. New people still wait for approval.'
            : 'Connect your company’s directory. People it lists join without waiting for approval, and people it deactivates are suspended here.'}{' '}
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
        <ErrorAlert error={problem || null} />
        {directory?.connected ? (
          <>
            {directory.ownerLeft && (
              <div role="alert" className="alert alert-warning text-sm">
                The directory says this organization&apos;s owner has left. Owners are never
                suspended, so transfer ownership on the Users page.
              </div>
            )}
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
              {google ? (
                <>
                  <dt className="text-base-content/60">Google Workspace</dt>
                  <dd className="break-all">Connected as {directory.connectedAs}</dd>
                </>
              ) : github ? (
                <>
                  <dt className="text-base-content/60">GitHub organization</dt>
                  <dd className="break-all">{directory.connectedAs}</dd>
                </>
              ) : (
                <>
                  <dt className="text-base-content/60">SCIM URL</dt>
                  <dd className="font-mono break-all">{directory.url}</dd>
                </>
              )}
              <dt className="text-base-content/60">{polled ? 'Last sync' : 'Last request'}</dt>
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
            <div className="flex gap-2">
              {polled ? (
                <>
                  <button
                    type="button"
                    className="btn btn-sm btn-outline"
                    disabled={busy}
                    onClick={() => sync.mutate()}
                  >
                    Sync now
                  </button>
                  {directory.googleDomain && <ConnectGoogle label="Reconnect" />}
                  {github && (
                    <a
                      className="btn btn-sm btn-outline"
                      href={githubConnectURL(directory.connectedAs)}
                    >
                      Reconnect
                    </a>
                  )}
                </>
              ) : (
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
                    if (ok) createToken.mutate()
                  }}
                >
                  Replace token
                </button>
              )}
              {!github && (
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
                        'New people wait for approval again.',
                      ],
                      confirmLabel: 'Disconnect',
                      tone: 'danger',
                    })
                    if (ok) disconnect.mutate()
                  }}
                >
                  Disconnect
                </button>
              )}
            </div>
          </>
        ) : (
          directory && (
            <div className="flex gap-2">
              {directory.googleDomain && <ConnectGoogle label="Connect Google Workspace" />}
              {directory.scim && (
                <button
                  type="button"
                  className="btn btn-sm btn-outline"
                  disabled={busy}
                  onClick={() => createToken.mutate()}
                >
                  Create SCIM token
                </button>
              )}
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

// ConnectGoogle leaves the console for Google's consent page.
function ConnectGoogle({ label }: { label: string }) {
  return (
    <a className="btn btn-sm btn-outline" href="/api/directory/google/connect">
      {label}
    </a>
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
