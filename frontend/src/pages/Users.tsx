import { Ban, Check, Crown, RotateCcw, Trash2 } from 'lucide-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '../authContext'
import { usePageTitle } from '../hooks/usePageTitle'
import {
  ROLES,
  approveMember,
  errorMessage,
  listMembers,
  removeMember,
  setMemberSuspended,
  transferOwnership,
  updateMemberRole,
  type Member,
  type Role,
} from '../api'
import { useConfirm } from '../lib/confirm'
import { downloadCsv, toCsv } from '../lib/csv'
import { docPageURL } from '../lib/faq'
import { CopyIcon } from '../components/CopyButton'
import { ErrorAlert, PageHeader } from '../components/ui'

function roleLabel(role: string): string {
  return role
    .split('_')
    .map((w) => w[0].toUpperCase() + w.slice(1))
    .join(' ')
}

function membersToCsv(members: Member[]): string {
  const header = ['Name', 'Email', 'Role', 'User ID']
  const rows = members.map((m) => [m.name, m.email, roleLabel(m.role), m.id])
  return toCsv(header, rows)
}

export default function Users() {
  usePageTitle('Users')
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const membersQuery = useQuery({
    queryKey: ['members'],
    queryFn: ({ signal }) => listMembers(signal),
  })
  const members = membersQuery.data?.members ?? []
  const canManage = membersQuery.data?.canManage ?? false
  const callerRole = membersQuery.data?.callerRole ?? 'member'

  const action = useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['members'] }),
  })
  const run = (fn: () => Promise<unknown>) => action.mutate(fn)
  const busy = action.isPending
  const error = action.error
    ? errorMessage(action.error)
    : membersQuery.error
      ? errorMessage(membersQuery.error)
      : null

  return (
    <>
      <PageHeader
        title="Users"
        subtitle={`${members.length} ${members.length === 1 ? 'member' : 'members'}`}
      >
        <button
          type="button"
          className="btn btn-sm btn-outline"
          disabled={members.length === 0}
          onClick={() => downloadCsv('users.csv', membersToCsv(members))}
        >
          Download CSV
        </button>
      </PageHeader>

      <p className="text-sm text-base-content/70 mb-4">
        Members of this organization&apos;s tailnet, with the role that determines what each may
        manage.{' '}
        <a
          className="link"
          href={docPageURL('reference/terminology', 'role')}
          target="_blank"
          rel="noreferrer"
        >
          Learn more
        </a>
        .
      </p>

      <ErrorAlert error={error} />

      <div className="card bg-base-100 shadow mb-8">
        <div className="card-body p-0">
          <div className="@4xl:overflow-x-auto">
            <table className="table table-stack">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Role</th>
                  {canManage && <th className="text-right">Actions</th>}
                </tr>
              </thead>
              <tbody>
                {members.map((m) => (
                  <MemberRow
                    key={m.id}
                    member={m}
                    caller={user?.ID === m.id}
                    canManage={canManage}
                    isOwner={callerRole === 'owner'}
                    busy={busy}
                    run={run}
                  />
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </>
  )
}

function MemberRow({
  member: m,
  caller,
  canManage,
  isOwner,
  busy,
  run,
}: {
  member: Member
  caller: boolean
  canManage: boolean
  isOwner: boolean
  busy: boolean
  run: (fn: () => Promise<unknown>) => void
}) {
  const confirm = useConfirm()
  const canRemove = canManage && m.role !== 'owner' && !caller

  return (
    <tr>
      <td className="font-medium">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="inline-flex items-center gap-1">
            {m.name}
            <CopyIcon text={m.name} label="name" />
          </span>
          {caller && <span className="badge badge-ghost badge-sm">You</span>}
          {m.pending && <span className="badge badge-warning badge-sm">Pending approval</span>}
          {m.awaitingSignIn && (
            <span className="badge badge-ghost badge-sm">Hasn&apos;t signed in</span>
          )}
          {m.suspended && (
            <span className="badge badge-error badge-sm">
              {m.suspendedByDirectory ? 'Suspended by directory' : 'Suspended'}
            </span>
          )}
        </div>
      </td>
      <td data-label="Email" className="wrap-anywhere">
        <span className="inline-flex items-center gap-1 @4xl:min-w-44">
          {m.email}
          <CopyIcon text={m.email} label="email" />
        </span>
      </td>
      <td data-label="Role">
        {canManage && m.role !== 'owner' ? (
          <select
            className="select select-bordered select-sm min-w-36 @max-4xl:min-w-40"
            value={m.role}
            disabled={busy}
            onChange={(e) => {
              // Read now: the action runs later, after React resets the select.
              const role = e.target.value as Role
              run(() => updateMemberRole(m.id, role))
            }}
          >
            {ROLES.filter((r) => r !== 'owner').map((r) => (
              <option key={r} value={r}>
                {roleLabel(r)}
              </option>
            ))}
          </select>
        ) : (
          <span className="badge badge-outline">{roleLabel(m.role)}</span>
        )}
      </td>
      {canManage && (
        <td className="@4xl:text-right @4xl:whitespace-nowrap @max-4xl:flex @max-4xl:flex-wrap @max-4xl:gap-2">
          {m.pending && (
            <button
              type="button"
              className="btn btn-xs btn-outline btn-success @4xl:mr-2"
              disabled={busy}
              onClick={() => run(() => approveMember(m.id))}
            >
              <Check className="size-3.5" aria-hidden="true" />
              Approve
            </button>
          )}
          {isOwner && !caller && !m.pending && !m.suspended && !m.awaitingSignIn && (
            <button
              type="button"
              className="btn btn-xs btn-outline @4xl:mr-2"
              disabled={busy}
              onClick={async () => {
                const ok = await confirm({
                  title: `Transfer ownership to ${m.name}?`,
                  consequences: [
                    'You will become an admin.',
                    "Auto-join turns off unless it's for the new owner's company.",
                  ],
                  confirmLabel: 'Transfer ownership',
                })
                if (ok) run(() => transferOwnership(m.id))
              }}
            >
              <Crown className="size-3.5" aria-hidden="true" />
              Make owner
            </button>
          )}
          {canRemove && m.suspended && !m.suspendedByDirectory && (
            <button
              type="button"
              className="btn btn-xs btn-outline btn-success @4xl:mr-2"
              disabled={busy}
              onClick={() => run(() => setMemberSuspended(m.id, false))}
            >
              <RotateCcw className="size-3.5" aria-hidden="true" />
              Restore
            </button>
          )}
          {canRemove && !m.suspended && !m.pending && (
            <button
              type="button"
              className="btn btn-xs btn-outline btn-warning @4xl:mr-2"
              disabled={busy}
              onClick={async () => {
                const ok = await confirm({
                  title: `Suspend ${m.name}?`,
                  consequences: [
                    'Their devices are logged out. After you restore them, they sign in on each one again.',
                    "They can't use the console or add devices.",
                    'Their pre-auth keys and unused invite links are revoked for good.',
                  ],
                  confirmLabel: 'Suspend',
                  tone: 'danger',
                })
                if (ok) run(() => setMemberSuspended(m.id, true))
              }}
            >
              <Ban className="size-3.5" aria-hidden="true" />
              Suspend
            </button>
          )}
          {canRemove && (
            <button
              type="button"
              className="btn btn-xs btn-outline btn-error"
              disabled={busy}
              onClick={async () => {
                const ok = await confirm({
                  title: m.pending
                    ? `Reject ${m.name}?`
                    : `Remove ${m.name} from this organization?`,
                  consequences: m.pending
                    ? ['Their account is deleted.']
                    : [
                        'Their devices will be removed from the tailnet.',
                        'They lose access to this organization.',
                      ],
                  confirmLabel: m.pending ? 'Reject' : 'Remove member',
                  tone: 'danger',
                })
                if (ok) run(() => removeMember(m.id))
              }}
            >
              <Trash2 className="size-3.5" aria-hidden="true" />
              {m.pending ? 'Reject' : 'Remove'}
            </button>
          )}
        </td>
      )}
    </tr>
  )
}
