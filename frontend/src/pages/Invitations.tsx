import { RelativeTime } from '../components/RelativeTime'
import { Ban, Copy, Link, UserPlus } from 'lucide-react'
import { useState } from 'react'
import { Navigate, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { usePageTitle } from '../hooks/usePageTitle'
import {
  ROLES,
  createInvite,
  createJoinRule,
  deleteInvite,
  deleteJoinRule,
  errorMessage,
  githubConnectURL,
  listInvites,
  listJoinRules,
  listMembers,
  type Invite,
  type JoinRule,
  type Role,
} from '../api'
import { useConfirm } from '../lib/confirm'
import Modal from '../components/Modal'
import DirectoryCard from '../components/DirectoryCard'
import CopyButton, { CopyIcon } from '../components/CopyButton'
import { downloadCsv, toCsv } from '../lib/csv'
import { docPageURL } from '../lib/faq'
import { EmptyRow, ErrorAlert, PageHeader, PageSpinner } from '../components/ui'

function roleLabel(role: string): string {
  return role
    .split('_')
    .map((w) => w[0].toUpperCase() + w.slice(1))
    .join(' ')
}

// parseNames splits newline-separated input, trims each line, and drops
// duplicates (case-insensitively, keeping the first casing seen).
function parseNames(input: string): string[] {
  const seen = new Set<string>()
  const names: string[] = []
  for (const raw of input.split('\n')) {
    const name = raw.trim()
    if (!name) continue
    const key = name.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    names.push(name)
  }
  return names
}

function invitesToCsv(invites: Invite[]): string {
  const header = ['Name', 'Role', 'Expires', 'Invite link']
  const rows = invites.map((i) => [
    i.name ?? '',
    roleLabel(i.role),
    i.expiresAt,
    `${window.location.origin}/invite/${i.token}`,
  ])
  return toCsv(header, rows)
}

export default function Invitations() {
  usePageTitle('Invitations')
  const queryClient = useQueryClient()
  // Invites are manager-only; reuses the ['members'] cache shared with
  // Users/Layout so this doesn't trigger an extra request.
  const membersQuery = useQuery({
    queryKey: ['members'],
    queryFn: ({ signal }) => listMembers(signal),
  })
  const canManage = membersQuery.data?.canManage ?? false
  const invitesQuery = useQuery({
    queryKey: ['invites'],
    queryFn: ({ signal }) => listInvites(signal),
    enabled: canManage,
  })
  const invites = invitesQuery.data?.invites ?? []

  const [inviting, setInviting] = useState(false)

  const deleteAction = useMutation({
    mutationFn: (id: string) => deleteInvite(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['invites'] }),
  })
  const busy = deleteAction.isPending
  const error = deleteAction.error
    ? errorMessage(deleteAction.error)
    : invitesQuery.error
      ? errorMessage(invitesQuery.error)
      : null

  if (membersQuery.isLoading) {
    return <PageSpinner />
  }
  // Invite management is manager-only; a plain member navigating here
  // directly is bounced to Machines, same as the nav link being hidden.
  if (!canManage) {
    return <Navigate to="/devices" replace />
  }

  return (
    <>
      <PageHeader
        title="Invitations"
        subtitle={`${invites.length} pending ${invites.length === 1 ? 'invite' : 'invites'}`}
      >
        <div className="flex items-center gap-2">
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => setInviting(true)}
          >
            <UserPlus className="size-3.5" aria-hidden="true" />
            Invite member
          </button>
          <button
            type="button"
            className="btn btn-sm btn-outline"
            disabled={invites.length === 0}
            onClick={() => downloadCsv('invitations.csv', invitesToCsv(invites))}
          >
            Download CSV
          </button>
        </div>
      </PageHeader>

      <p className="text-sm text-base-content/70 mb-4">
        An invite is a link that adds whoever opens it to this organization with the chosen role.
        Ownscale doesn&apos;t email it, so share it yourself.{' '}
        <a
          className="link"
          href={docPageURL('use-cases/organizations')}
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
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Role</th>
                  <th>Expires</th>
                  <th className="text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {invites.length === 0 && <EmptyRow colSpan={4}>No pending invites.</EmptyRow>}
                {invites.map((i) => (
                  <tr key={i.id}>
                    <td>
                      {i.name ? (
                        <span className="inline-flex items-center gap-1">
                          {i.name}
                          <CopyIcon text={i.name} label="name" />
                        </span>
                      ) : (
                        <span className="opacity-60">(link only)</span>
                      )}
                    </td>
                    <td>{roleLabel(i.role)}</td>
                    <td>
                      <RelativeTime value={i.expiresAt} />
                    </td>
                    <td className="text-right">
                      <CopyButton
                        text={`${window.location.origin}/invite/${i.token}`}
                        className="btn btn-xs btn-outline mr-2"
                      >
                        <Copy className="size-3.5" aria-hidden="true" />
                        Copy link
                      </CopyButton>
                      <button
                        type="button"
                        className="btn btn-xs btn-outline btn-error"
                        disabled={busy}
                        onClick={() => deleteAction.mutate(i.id)}
                      >
                        <Ban className="size-3.5" aria-hidden="true" />
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <AutoJoinCard />
      <DirectoryCard />

      {inviting && (
        <InviteDialog
          onClose={() => setInviting(false)}
          onCreated={() => queryClient.invalidateQueries({ queryKey: ['invites'] })}
        />
      )}
    </>
  )
}

// GITHUB_RESULTS explains how connecting GitHub ended. The keys must match
// the constants in handlers/github_directory.go.
const GITHUB_RESULTS: Record<string, string> = {
  denied: 'GitHub wasn’t connected, because access wasn’t given.',
  'not-installed':
    'The GitHub App isn’t installed on that organization. Check the name, and install the app when GitHub asks.',
  requested:
    'GitHub asked an owner of that organization to install the app. Connect it here after they approve.',
  'not-owner': 'Only an owner of that GitHub organization can connect it.',
  'owner-outside':
    'This organization’s owner must sign in with GitHub and be a member of that GitHub organization.',
  taken:
    'That GitHub organization already uses auto-join with another organization on this server.',
  'other-directory':
    'Another GitHub organization or directory is already connected. Turn off its auto-join first.',
  failed: 'GitHub couldn’t be connected. Try again.',
}

const accountKinds: Record<string, string> = {
  google: 'Google Workspace accounts',
  microsoft: 'Microsoft accounts',
  github: 'GitHub accounts',
}

// companyLabel describes who a join rule lets in, e.g. "Google Workspace
// accounts at acme.com".
function companyLabel(rule: JoinRule): string {
  const accounts = accountKinds[rule.provider] ?? 'SSO accounts'
  return `${accounts} ${rule.provider === 'github' ? 'in' : 'at'} ${rule.company}`
}

// AutoJoinCard manages join rules: people whose login proves the
// organization's company can sign up into it without an invite,
// pending approval on the Users page.
function AutoJoinCard() {
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const rulesQuery = useQuery({
    queryKey: ['joinRules'],
    queryFn: ({ signal }) => listJoinRules(signal),
  })
  const action = useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSuccess: () =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: ['joinRules'] }),
        queryClient.invalidateQueries({ queryKey: ['directory'] }),
      ]),
  })
  const [searchParams] = useSearchParams()
  const githubResult = searchParams.get('github') ?? ''
  const rules = rulesQuery.data?.rules ?? []
  const claimable = rulesQuery.data?.claimable ?? null
  const claimed = rules.some((r) => r.provider === claimable?.provider && r.key === claimable?.key)
  const error = action.error
    ? errorMessage(action.error)
    : rulesQuery.error
      ? errorMessage(rulesQuery.error)
      : Object.hasOwn(GITHUB_RESULTS, githubResult)
        ? GITHUB_RESULTS[githubResult]
        : null

  return (
    <div className="card bg-base-100 shadow mb-8">
      <div className="card-body">
        <h2 className="card-title text-base">Auto-join</h2>
        <p className="text-sm text-base-content/70">
          Let people from your company sign up into this organization without an invite. Later an
          admin can approve them and they will be able to login.{' '}
          <a
            className="link"
            href={docPageURL('use-cases/organizations', 'auto-join')}
            target="_blank"
            rel="noreferrer"
          >
            How auto-join works
          </a>
          .
        </p>
        <ErrorAlert error={error} />
        {rules.map((r) => (
          <div key={`${r.provider}/${r.key}`} className="flex items-center gap-2">
            <span className="flex-1 text-sm">{companyLabel(r)} can join.</span>
            <button
              type="button"
              className="btn btn-xs btn-outline btn-error"
              disabled={action.isPending}
              onClick={async () => {
                const ok = await confirm({
                  title: `Turn off auto-join for ${r.company}?`,
                  consequences: [
                    'Members who already joined stay.',
                    'Directory sync, if connected, is disconnected.',
                  ],
                  confirmLabel: 'Turn off',
                  tone: 'danger',
                })
                if (ok) action.mutate(() => deleteJoinRule(r))
              }}
            >
              Turn off
            </button>
          </div>
        ))}
        {claimable && !claimed && (
          <div>
            <button
              type="button"
              className="btn btn-sm btn-outline"
              disabled={action.isPending}
              onClick={() => action.mutate(() => createJoinRule())}
            >
              Let {companyLabel(claimable)} join
            </button>
          </div>
        )}
        {rulesQuery.data?.github && <ConnectGitHub />}
        {!claimable && !rulesQuery.data?.github && rules.length === 0 && rulesQuery.isSuccess && (
          <p className="text-sm text-base-content/70">
            {rulesQuery.data.ownerCompany
              ? `Only admins who sign in with a company account at ${rulesQuery.data.ownerCompany}, the company of this organization's owner, can turn it on.`
              : "Unavailable because this organization's owner doesn't sign in with a company account: Google Workspace, a Microsoft work or school account, or SSO with a verified email address at the company. Public email domains such as gmail.com don't count."}
          </p>
        )}
      </div>
    </div>
  )
}

// ConnectGitHub leaves the console for GitHub, where an owner of the named
// organization installs the app and proves they own it.
function ConnectGitHub() {
  const [name, setName] = useState('')
  return (
    <form
      className="flex flex-wrap items-end gap-2"
      onSubmit={(e) => {
        e.preventDefault()
        window.location.assign(githubConnectURL(name.trim()))
      }}
    >
      <label className="fieldset">
        <span className="fieldset-legend">GitHub organization</span>
        <input
          type="text"
          required
          className="input input-sm input-bordered"
          placeholder="acme-inc"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </label>
      <button type="submit" className="btn btn-sm btn-outline mb-1">
        Connect GitHub
      </button>
    </form>
  )
}

// InviteResult is the outcome of creating one invite from a parsed name
// (or the single link-only invite, when no name was given).
interface InviteResult {
  name: string
  invite?: Invite
  error?: string
}

// InviteDialog creates one or more invite links and shows them for sharing.
function InviteDialog({ onClose, onCreated }: { onClose: () => void; onCreated: () => void }) {
  const [namesInput, setNamesInput] = useState('')
  const [role, setRole] = useState<Role>('member')
  const create = useMutation({
    mutationFn: async (): Promise<InviteResult[]> => {
      const names = parseNames(namesInput)
      // 0 or 1 name behaves exactly as before: a single createInvite call,
      // whose errors surface through create.error rather than a per-row
      // result.
      if (names.length <= 1) {
        const target = names[0] ?? ''
        const { invite } = await createInvite(target, role)
        return [{ name: target, invite }]
      }
      const settled = await Promise.allSettled(names.map((name) => createInvite(name, role)))
      return settled.map((r, i) => ({
        name: names[i],
        invite: r.status === 'fulfilled' ? r.value.invite : undefined,
        error: r.status === 'rejected' ? errorMessage(r.reason) : undefined,
      }))
    },
    onSuccess: onCreated,
  })
  const results = create.data

  return (
    <Modal open onClose={onClose} title="Invite new members">
      {results && results.length === 1 && results[0].invite ? (
        <div className="space-y-4">
          <p className="text-sm opacity-70">
            Share this link with the person you&rsquo;re inviting. It expires in 7 days.
          </p>
          <div className="join w-full">
            <input
              type="text"
              readOnly
              className="input input-bordered join-item w-full"
              value={`${window.location.origin}/invite/${results[0].invite.token}`}
            />
            <CopyButton
              text={`${window.location.origin}/invite/${results[0].invite.token}`}
              className="btn join-item"
            >
              <Copy className="size-3.5" aria-hidden="true" />
              Copy
            </CopyButton>
          </div>
          <div className="modal-action">
            <button type="button" className="btn" onClick={onClose}>
              Done
            </button>
          </div>
        </div>
      ) : results ? (
        <div className="space-y-4">
          <p className="text-sm opacity-70">
            Share each link with the person it&rsquo;s for. They expire in 7 days.
          </p>
          <ul className="space-y-2">
            {results.map((r, i) => (
              <li key={i} className="flex items-center gap-2">
                <span className="text-sm flex-1 truncate">{r.name}</span>
                {r.invite ? (
                  <CopyButton
                    text={`${window.location.origin}/invite/${r.invite.token}`}
                    className="btn btn-xs btn-outline"
                  >
                    <Copy className="size-3.5" aria-hidden="true" />
                    Copy link
                  </CopyButton>
                ) : (
                  <span className="text-error text-xs">{r.error}</span>
                )}
              </li>
            ))}
          </ul>
          <div className="modal-action">
            <button type="button" className="btn" onClick={onClose}>
              Done
            </button>
          </div>
        </div>
      ) : (
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <ErrorAlert error={create.error ? errorMessage(create.error) : null} />
          <fieldset className="fieldset">
            <legend className="fieldset-legend">
              Names - each invite will have a name for easier identification.
            </legend>
            <textarea
              className="textarea textarea-bordered w-full"
              rows={3}
              placeholder="Optional, one per line"
              value={namesInput}
              onChange={(e) => setNamesInput(e.target.value)}
              autoComplete="off"
              data-1p-ignore
              data-lpignore="true"
              data-bwignore
              data-form-type="other"
              data-protonpass-ignore
            />
          </fieldset>
          <fieldset className="fieldset">
            <legend className="fieldset-legend">Role</legend>
            <select
              className="select select-bordered w-full"
              value={role}
              onChange={(e) => setRole(e.target.value as Role)}
            >
              {ROLES.filter((r) => r !== 'owner').map((r) => (
                <option key={r} value={r}>
                  {roleLabel(r)}
                </option>
              ))}
            </select>
          </fieldset>
          <div className="modal-action">
            <button type="submit" className="btn btn-primary" disabled={create.isPending}>
              <Link className="size-3.5" aria-hidden="true" />
              Create invite link(s)
            </button>
            <button type="button" className="btn btn-ghost" onClick={onClose}>
              Cancel
            </button>
          </div>
        </form>
      )}
    </Modal>
  )
}
