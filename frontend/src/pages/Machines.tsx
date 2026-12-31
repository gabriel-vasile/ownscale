import { ExpiryDialog, RenameDialog, TagsDialog, RoutesDialog } from '../components/MachineDialogs'
import { useDialogAction } from '../hooks/useDialogAction'
import { RelativeTime } from '../components/RelativeTime'
import {
  ChevronDown,
  Ellipsis,
  KeyRound,
  Laptop,
  Link2,
  LogOut,
  Pencil,
  Plus,
  Route,
  Server,
  Tag,
  TerminalSquare,
  Trash2,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { Menu, MenuButton, MenuItem, MenuItems } from '@headlessui/react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useSearchParams } from 'react-router-dom'
import { usePageTitle } from '../hooks/usePageTitle'
import { docPageURL } from '../lib/faq'
import { useConfirm } from '../lib/confirm'
import { renameDismissed } from '../lib/renameDismissal'
import { useAuth } from '../authContext'
import Modal from '../components/Modal'
import { CopyIcon } from '../components/CopyButton'
import {
  deleteMachine,
  errorMessage,
  exitNodeStatus,
  subnetRouterStatus,
  expireMachine,
  listFunnelRoutes,
  listMachines,
  type Machine,
} from '../api'
import ClientDeviceDialog from '../components/ClientDeviceDialog'
import CreateAuthKeyDialog from '../components/CreateAuthKeyDialog'
import RenameOrgDialog from '../components/RenameOrgDialog'
import WaitingDeviceDialog from '../components/WaitingDeviceDialog'
import {
  AgentBadge,
  EphemeralBadge,
  ErrorAlert,
  ExitNodeBadge,
  PageHeader,
  SSHNodeBadge,
  StatusBadge,
  SubnetRouterBadge,
  TagBadge,
} from '../components/ui'
import { rawTextProps } from '../lib/inputProps'
import { downloadCsv, toCsv } from '../lib/csv'

// refreshIntervalMs is how often the Machines page reloads the list, so online
// status, last seen and expiry stay current.
const refreshIntervalMs = 10_000

// searchDelayMs is how long the search box waits for typing to stop before
// filtering, so a word costs one request instead of one per keystroke.
const searchDelayMs = 300

// isExpired uses the server's verdict on the expiry rather than comparing
// it with this browser's clock, which may be off.
function isExpired(m: Machine): boolean {
  return m.expired
}

function ipv4(m: Machine): string | undefined {
  return m.ipAddresses.find((ip) => !ip.includes(':'))
}

function tags(m: Machine): string[] {
  return m.tags ?? []
}

function statusLabel(m: Machine): string {
  if (isExpired(m)) return 'Expired'
  return m.online ? 'Connected' : 'Offline'
}

function machinesToCsv(machines: Machine[]): string {
  const header = ['Name', 'IP addresses', 'Owner', 'Status', 'Tags', 'Last seen', 'Expiry']
  const rows = machines.map((m) => [
    m.givenName,
    m.ipAddresses.join('; '),
    m.user?.name ?? '',
    statusLabel(m),
    tags(m).join('; '),
    m.lastSeen ?? '',
    m.expiry ?? '',
  ])
  return toCsv(header, rows)
}

export default function Machines() {
  usePageTitle('Devices')
  const [searchParams, setSearchParams] = useSearchParams()
  const q = searchParams.get('q') ?? ''
  const userFilter = searchParams.get('user') ?? ''
  const status = searchParams.get('status') ?? ''
  const filtered = q !== '' || userFilter !== '' || status !== ''

  const queryClient = useQueryClient()
  const filters = { q, user: userFilter, status }
  // Polling pauses while the tab is hidden. Dialogs keep their own copy of the
  // machine, so a refresh can't reset what's being edited.
  const query = useQuery({
    queryKey: ['machines', filters],
    queryFn: ({ signal }) => listMachines(filters, signal),
    placeholderData: keepPreviousData,
    refetchInterval: refreshIntervalMs,
    refetchOnWindowFocus: true,
  })
  const machines = query.data?.machines ?? []
  const users = query.data?.users ?? []
  const assignableUsers = query.data?.assignableUsers ?? []
  const total = query.data?.total ?? 0
  const canManage = query.data?.canManage ?? false
  // Without data the page has nothing to show but the error.
  const failed = query.data == null && query.error != null
  const [actionError, setActionError] = useState<string | null>(null)
  const error = actionError ?? (query.error ? errorMessage(query.error) : null)
  const reload = () => {
    setActionError(null)
    void queryClient.invalidateQueries({ queryKey: ['machines'] })
  }
  const [dialog, setDialog] = useState<MachineDialog | null>(null)
  const closeDialog = () => setDialog(null)
  const { user } = useAuth()
  const offerRename = user != null && query.data?.total === 0 && !renameDismissed(user.ID)

  // Filters replace the history entry, so Back leaves the page instead of
  // stepping through every filter change.
  const updateFilter = (key: string, value: string) => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (value) next.set(key, value)
        else next.delete(key)
        return next
      },
      { replace: true },
    )
  }

  const [qInput, setQInput] = useState(q)
  // Follows the URL when it changes some other way, e.g. Clear or Back.
  // Adjusted during render (not an effect) to avoid an extra render pass.
  const [prevQ, setPrevQ] = useState(q)
  if (q !== prevQ) {
    setPrevQ(q)
    setQInput(q)
  }
  useEffect(() => {
    if (qInput === q) return
    const timer = setTimeout(() => updateFilter('q', qInput), searchDelayMs)
    return () => clearTimeout(timer)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [qInput])

  return (
    <>
      {offerRename && <RenameOrgDialog userID={user.ID} blocked={dialog !== null} />}
      <PageHeader
        title="Devices"
        subtitle={
          <>
            Devices that have joined this tailnet.{' '}
            <a className="link" href={docPageURL('connect')} target="_blank" rel="noreferrer">
              How to add one
            </a>
          </>
        }
      >
        {!failed && (
          <Menu>
            <MenuButton className="btn btn-sm btn-primary">
              <Plus className="size-3.5" aria-hidden="true" />
              Add device
              <ChevronDown className="size-3.5" aria-hidden="true" />
            </MenuButton>
            <MenuItems
              as="ul"
              anchor="bottom end"
              className="menu flex-nowrap bg-base-100 rounded-box z-10 w-72 p-2 shadow [--anchor-gap:4px] [--anchor-padding:8px] focus:outline-none"
            >
              <li>
                <MenuItem>
                  <button
                    type="button"
                    className="data-focus:bg-base-content/10 items-start"
                    onClick={() => setDialog({ kind: 'client' })}
                  >
                    <Laptop className="size-4 mt-0.5" aria-hidden="true" />
                    <span>
                      <span className="block font-medium">Client device</span>
                      <span className="block text-xs opacity-60">
                        Laptop or phone that signs in
                      </span>
                    </span>
                  </button>
                </MenuItem>
              </li>
              <li>
                <MenuItem>
                  <button
                    type="button"
                    className="data-focus:bg-base-content/10 items-start"
                    onClick={() => setDialog({ kind: 'server' })}
                  >
                    <Server className="size-4 mt-0.5" aria-hidden="true" />
                    <span>
                      <span className="block font-medium">Server</span>
                      <span className="block text-xs opacity-60">
                        Joins without a browser, using a pre-auth key
                      </span>
                    </span>
                  </button>
                </MenuItem>
              </li>
              <li>
                <MenuItem>
                  <button
                    type="button"
                    className="data-focus:bg-base-content/10 items-start"
                    onClick={() => setDialog({ kind: 'waiting' })}
                  >
                    <Link2 className="size-4 mt-0.5" aria-hidden="true" />
                    <span>
                      <span className="block font-medium">Waiting device</span>
                      <span className="block text-xs opacity-60">
                        Paste the login URL a device is showing and pick its owner
                      </span>
                    </span>
                  </button>
                </MenuItem>
              </li>
            </MenuItems>
          </Menu>
        )}
      </PageHeader>

      {dialog?.kind === 'client' && <ClientDeviceDialog onClose={closeDialog} />}
      {dialog?.kind === 'waiting' && (
        <WaitingDeviceDialog users={assignableUsers} onClose={closeDialog} onDone={reload} />
      )}
      {dialog?.kind === 'server' && (
        <CreateAuthKeyDialog
          users={assignableUsers}
          canManage={canManage}
          onClose={closeDialog}
          onCreated={() => {}}
        />
      )}
      {dialog?.kind === 'rename' && (
        <RenameDialog machine={dialog.machine} onClose={closeDialog} onDone={reload} />
      )}
      {dialog?.kind === 'tags' && (
        <TagsDialog machine={dialog.machine} onClose={closeDialog} onDone={reload} />
      )}
      {dialog?.kind === 'routes' && (
        <RoutesDialog machine={dialog.machine} onClose={closeDialog} onDone={reload} />
      )}
      {dialog?.kind === 'expiry' && (
        <ExpiryDialog machine={dialog.machine} onClose={closeDialog} onDone={reload} />
      )}
      {dialog?.kind === 'removeInternal' && (
        <RemoveInternalDialog machine={dialog.machine} onClose={closeDialog} onDone={reload} />
      )}

      <ErrorAlert error={error} />

      {!failed && (
        <>
          <form className="flex flex-wrap gap-2 mb-4" onSubmit={(e) => e.preventDefault()}>
            <input
              {...rawTextProps}
              type="text"
              placeholder="Search by name, IP, or tag…"
              className="input input-bordered input-sm w-full sm:w-64"
              value={qInput}
              onChange={(e) => setQInput(e.target.value)}
            />
            <select
              className="select select-bordered select-sm w-full sm:w-auto"
              value={userFilter}
              onChange={(e) => updateFilter('user', e.target.value)}
            >
              <option value="">All users</option>
              {users.map((u) => (
                <option key={u.id} value={u.name}>
                  {u.name}
                </option>
              ))}
            </select>
            <select
              className="select select-bordered select-sm w-full sm:w-auto"
              value={status}
              onChange={(e) => updateFilter('status', e.target.value)}
            >
              <option value="">Any status</option>
              <option value="online">Connected</option>
              <option value="offline">Offline</option>
              <option value="expired">Expired</option>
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
            <button
              type="button"
              className="btn btn-sm btn-outline ml-auto"
              disabled={machines.length === 0}
              onClick={() => downloadCsv('devices.csv', machinesToCsv(machines))}
            >
              Download CSV
            </button>
          </form>

          {filtered && (
            <p className="text-sm opacity-60 mb-2">
              {machines.length} of {total} devices
            </p>
          )}

          <div className="card bg-base-100 shadow">
            <div className="card-body p-0">
              {machines.length > 0 ? (
                <div className="@4xl:overflow-x-auto">
                  <table className="table table-stack">
                    <thead>
                      <tr>
                        <th className="whitespace-nowrap">Name</th>
                        <th className="whitespace-nowrap">Addresses</th>
                        <th className="whitespace-nowrap">Last seen</th>
                        <th className="text-right whitespace-nowrap sticky right-0 bg-base-100">
                          Actions
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {machines.map((m) => (
                        <MachineRow
                          key={m.id}
                          machine={m}
                          canManage={canManage}
                          canEdit={m.canEdit}
                          onChange={reload}
                          onError={setActionError}
                          onOpen={(kind) => setDialog({ kind, machine: m })}
                        />
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="p-8 text-center opacity-60">
                  {filtered
                    ? 'No devices match the current filters.'
                    : 'No devices registered yet.'}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </>
  )
}

// MachineDialog is the dialog the Machines page has open, if any.
type MachineDialog =
  | { kind: 'client' | 'server' | 'waiting' }
  | { kind: 'rename' | 'tags' | 'routes' | 'expiry' | 'removeInternal'; machine: Machine }

type MachineDialogKind = Exclude<MachineDialog['kind'], 'client' | 'server' | 'waiting'>

// RemoveInternalDialog removes a funnel's internal machine, listing the
// funnels that go with it.
function RemoveInternalDialog({
  machine: m,
  onClose,
  onDone,
}: {
  machine: Machine
  onClose: () => void
  onDone: () => void
}) {
  const funnelsQuery = useQuery({
    queryKey: ['funnel'],
    queryFn: ({ signal }) => listFunnelRoutes(signal),
  })
  const funnels = funnelsQuery.data?.funnelRoutes ?? null
  const funnelsError = funnelsQuery.error ? errorMessage(funnelsQuery.error) : null
  const { busy, error, run } = useDialogAction(onClose, onDone)

  return (
    <Modal open onClose={onClose} title={`Remove ${m.givenName}`} className="whitespace-normal">
      <span>
        This device is used internally by the funnel feature. The following funnels will be deleted
        and no longer accessible:
      </span>
      {funnelsError ? (
        <ErrorAlert error={funnelsError} />
      ) : funnels === null ? (
        <div className="flex justify-center py-2">
          <span className="loading loading-spinner loading-sm"></span>
        </div>
      ) : funnels.length === 0 ? (
        <p className="text-sm opacity-60">No funnels are currently configured.</p>
      ) : (
        <ul className="list-disc list-inside space-y-1">
          {funnels.map((f) => (
            <li key={f.id} className="font-mono text-sm">
              {f.hostname}
            </li>
          ))}
        </ul>
      )}
      <ErrorAlert error={error} />
      <div className="modal-action">
        <button
          type="button"
          className="btn btn-error"
          disabled={busy || (funnels === null && !funnelsError)}
          onClick={() => run(() => deleteMachine(m.id))}
        >
          <Trash2 className="size-3.5" aria-hidden="true" />
          Delete device and funnels
        </button>
        <button type="button" className="btn btn-ghost" onClick={onClose}>
          Cancel
        </button>
      </div>
    </Modal>
  )
}

// MachineRow renders one machine. canEdit allows renaming, expiring and
// removing it; tags and routes need canManage. Its dialogs are opened on the
// page through onOpen.
function MachineRow({
  machine: m,
  canManage,
  canEdit,
  onChange,
  onError,
  onOpen,
}: {
  machine: Machine
  canManage: boolean
  canEdit: boolean
  onChange: () => void
  onError: (message: string) => void
  onOpen: (kind: MachineDialogKind) => void
}) {
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  // Nodes Ownscale creates (the funnel agent, a browser SSH session's node)
  // can't be SSHed into or edited.
  const locked = m.internal || m.sshNode
  const funnelConsequences = async () => {
    try {
      const { funnelRoutes } = await queryClient.fetchQuery({
        queryKey: ['funnel'],
        queryFn: ({ signal }) => listFunnelRoutes(signal),
      })
      return funnelRoutes
        .filter((f) => f.targetNodeId === m.id)
        .map((f) => `Funnel ${f.hostname} will stop working.`)
    } catch {
      return ['Funnels pointing at it will stop working.']
    }
  }
  const action = useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSuccess: onChange,
    onError: (err) => onError(errorMessage(err)),
  })
  const busy = action.isPending
  const run = (fn: () => Promise<unknown>) => action.mutate(fn)
  const expired = isExpired(m)

  return (
    <tr>
      <td className="@4xl:whitespace-nowrap @max-4xl:pr-16">
        <div className="font-bold font-mono">
          <span className="inline-flex items-center gap-1">
            {ipv4(m) ? (
              <Link to={`/devices/${ipv4(m)}`} className="link link-hover">
                {m.givenName}
              </Link>
            ) : (
              m.givenName
            )}
            <CopyIcon text={m.givenName} label="device name" />
          </span>
        </div>
        <div className="text-sm opacity-60">
          {m.user?.name ? (
            <span className="inline-flex items-center gap-1">
              {m.user.name}
              <CopyIcon text={m.user.name} label="user name" />
            </span>
          ) : (
            '—'
          )}
        </div>
        <div className="flex flex-wrap gap-1 mt-1">
          {expired && <StatusBadge status="expired" />}
          {!m.expiry && <span className="badge badge-ghost badge-sm">No expiry</span>}
          <ExitNodeBadge status={exitNodeStatus(m)} />
          <SubnetRouterBadge status={subnetRouterStatus(m)} />
          {m.sshNode && <SSHNodeBadge />}
          {m.ephemeral && <EphemeralBadge />}
          {m.internal && <AgentBadge />}
          {tags(m).map((t) => (
            <TagBadge key={t} tag={t} />
          ))}
        </div>
      </td>
      <td data-label="Addresses" className="@4xl:whitespace-nowrap">
        <div className="font-mono text-sm">
          {m.ipAddresses.map((ip) => (
            <div key={ip} className="flex items-center gap-1">
              {ip}
              <CopyIcon text={ip} label="IP address" />
            </div>
          ))}
        </div>
      </td>
      <td data-label="Last seen" className="whitespace-nowrap">
        {m.online && !expired ? (
          <span className="inline-flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-success inline-block"></span> Connected
          </span>
        ) : m.lastSeen ? (
          <RelativeTime value={m.lastSeen} />
        ) : (
          <span className="opacity-60">Never</span>
        )}
      </td>
      <td className="text-right whitespace-nowrap @4xl:bg-base-100 @4xl:sticky @4xl:right-0 @max-4xl:absolute @max-4xl:top-2 @max-4xl:right-0">
        {/* Headless UI renders the items in a portal next to the button, so the
            table's scroll container can't clip them. */}
        <Menu>
          <MenuButton className="btn btn-sm btn-ghost btn-square" aria-label="Actions">
            <Ellipsis className="size-4" aria-hidden="true" />
          </MenuButton>
          <MenuItems
            as="ul"
            anchor="bottom end"
            className="menu flex-nowrap bg-base-100 rounded-box z-10 w-56 p-2 shadow [--anchor-gap:4px] [--anchor-padding:8px] focus:outline-none"
          >
            <li>
              <MenuItem disabled={locked || !m.online || expired}>
                <button
                  type="button"
                  className="data-focus:bg-base-content/10"
                  disabled={locked || !m.online || expired}
                  // A full page load, not client-side routing: the SSH page
                  // needs its own Content-Security-Policy to run the
                  // Tailscale WebAssembly client (see server.sshCSP).
                  onClick={() => {
                    window.location.href = `/devices/${m.id}/ssh`
                  }}
                >
                  <TerminalSquare className="size-3.5" aria-hidden="true" />
                  SSH
                </button>
              </MenuItem>
            </li>
            <li>
              <MenuItem disabled={locked || !canEdit}>
                <button
                  type="button"
                  className="data-focus:bg-base-content/10"
                  disabled={locked || !canEdit}
                  onClick={() => onOpen('rename')}
                >
                  <Pencil className="size-3.5" aria-hidden="true" />
                  Edit device name
                </button>
              </MenuItem>
            </li>
            <li>
              <MenuItem disabled={locked || !canManage}>
                <button
                  type="button"
                  className="data-focus:bg-base-content/10"
                  disabled={locked || !canManage}
                  onClick={() => onOpen('tags')}
                >
                  <Tag className="size-3.5" aria-hidden="true" />
                  Edit ACL tags
                </button>
              </MenuItem>
            </li>
            <li>
              <MenuItem disabled={locked || !canManage}>
                <button
                  type="button"
                  className="data-focus:bg-base-content/10"
                  disabled={locked || !canManage}
                  onClick={() => onOpen('routes')}
                >
                  <Route className="size-3.5" aria-hidden="true" />
                  Edit route settings
                </button>
              </MenuItem>
            </li>
            <li>
              <MenuItem disabled={locked || !canEdit}>
                <button
                  type="button"
                  className="data-focus:bg-base-content/10"
                  disabled={locked || !canEdit}
                  onClick={() => onOpen('expiry')}
                >
                  <KeyRound className="size-3.5" aria-hidden="true" />
                  {m.expiry ? 'Disable key expiry' : 'Enable key expiry'}
                </button>
              </MenuItem>
            </li>
            <li className="border-t border-base-200 mt-1 pt-1">
              <MenuItem disabled={expired || busy || m.internal || !canEdit}>
                <button
                  type="button"
                  className="text-error data-focus:bg-base-content/10"
                  disabled={expired || busy || m.internal || !canEdit}
                  onClick={async () => {
                    const ok = await confirm({
                      title: `Expire the session of ${m.givenName}?`,
                      consequences: [
                        'It is disconnected now and has to log in again to reconnect.',
                        'Nothing is deleted.',
                      ],
                      confirmLabel: 'Expire session',
                      tone: 'danger',
                    })
                    if (ok) run(() => expireMachine(m.id))
                  }}
                >
                  <LogOut className="size-3.5" aria-hidden="true" />
                  Expire session
                </button>
              </MenuItem>
            </li>
            <li>
              <MenuItem disabled={busy || !canEdit}>
                <button
                  type="button"
                  className="text-error data-focus:bg-base-content/10"
                  disabled={busy || !canEdit}
                  onClick={async () => {
                    if (m.internal) {
                      onOpen('removeInternal')
                      return
                    }
                    const ok = await confirm({
                      title: `Permanently remove ${m.givenName}?`,
                      consequences: [
                        `${m.givenName} will not be accesible anymore on the tailnet.`,
                        ...(await funnelConsequences()),
                      ],
                      confirmLabel: 'Remove',
                      tone: 'danger',
                    })
                    if (ok)
                      run(async () => {
                        await deleteMachine(m.id)
                        await queryClient.invalidateQueries({ queryKey: ['funnel'] })
                      })
                  }}
                >
                  <Trash2 className="size-3.5" aria-hidden="true" />
                  Remove
                </button>
              </MenuItem>
            </li>
          </MenuItems>
        </Menu>
      </td>
    </tr>
  )
}
