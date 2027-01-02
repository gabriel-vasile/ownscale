import { AlignLeft, FlaskConical, Save } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  getAccessControlPolicy,
  updateAccessControlPolicy,
  checkAccessControlPolicy,
  errorMessage,
  formatHuJSON,
  type AccessControlResponse,
} from '../api'
import DiffModal from '../components/DiffModal'
import LineNumberedTextarea from '../components/LineNumberedTextarea'
import { usePageTitle } from '../hooks/usePageTitle'
import { ErrorAlert, PageHeader, PageSpinner } from '../components/ui'
import { docPageURL } from '../lib/faq'

// Cheatsheet is a static reference for headscale's HuJSON ACL policy syntax
// (https://headscale.net/stable/ref/acls/), shown next to the editor.
function Cheatsheet() {
  return (
    <div className="card bg-base-100 shadow h-full">
      <div className="card-body">
        <h2 className="card-title">Cheatsheet</h2>
        <p className="text-sm text-base-content/70">
          The policy is{' '}
          <a
            className="link"
            href="https://nigeltao.github.io/blog/2021/json-with-commas-comments.html"
            target="_blank"
            rel="noreferrer"
          >
            JWCC
          </a>{' '}
          (JSON with comments and trailing commas allowed). Check the{' '}
          <a
            className="link"
            href="https://headscale.net/stable/ref/policy/"
            target="_blank"
            rel="noreferrer"
          >
            full reference
          </a>{' '}
          for what is achievable using policies, or see Ownscale&apos;s own{' '}
          <a
            className="link"
            href={docPageURL('reference/terminology', 'access-control-policy')}
            target="_blank"
            rel="noreferrer"
          >
            terminology
          </a>
          .
        </p>

        <div className="divider my-2">Top-level keys</div>
        <dl className="text-sm space-y-2">
          <div>
            <dt className="font-semibold">groups</dt>
            <dd className="text-base-content/70">
              Named lists of users, e.g.{' '}
              <code>"group:eng": ["alice@example.com", "bob@example.com"]</code>
            </dd>
          </div>
          <div>
            <dt className="font-semibold">tagOwners</dt>
            <dd className="text-base-content/70">
              Who can assign a tag, e.g. <code>"tag:server": ["group:eng"]</code>
            </dd>
          </div>
          <div>
            <dt className="font-semibold">hosts</dt>
            <dd className="text-base-content/70">
              Named IP/CIDR aliases, e.g. <code>"internal": "10.0.0.0/8"</code>
            </dd>
          </div>
          <div>
            <dt className="font-semibold">acls</dt>
            <dd className="text-base-content/70">
              List of rules: <code>action</code> (<code>"accept"</code>), <code>src</code>,{' '}
              <code>dst</code> (host:port).
            </dd>
          </div>
          <div>
            <dt className="font-semibold">ssh</dt>
            <dd className="text-base-content/70">
              Tailscale SSH rules: <code>action</code> (<code>"accept"</code>), <code>src</code>,{' '}
              <code>dst</code>, <code>users</code> (<code>"root"</code>,{' '}
              <code>"autogroup:nonroot"</code>). <code>src</code> and <code>dst</code> can't be{' '}
              <code>*</code>; use <code>autogroup:self</code> for a user's own devices. Target
              devices must run <code>tailscale up --ssh</code>, and <code>acls</code> must allow
              port 22.
            </dd>
          </div>
          <div>
            <dt className="font-semibold">tests</dt>
            <dd className="text-base-content/70">
              Checks run by <em>Run tests</em> and on every save; a failing test blocks the save.
              Each has a <code>src</code> and <code>accept</code> / <code>deny</code> lists of
              destinations, e.g.{' '}
              <code>{'{"src": "alice@example.com", "accept": ["tag:server:22"]}'}</code>
            </dd>
          </div>
        </dl>

        <div className="divider my-2">Example</div>
        <pre className="text-xs bg-base-200 rounded p-3 overflow-x-auto whitespace-pre-wrap">
          {`{
  "groups": {
    "group:eng": ["alice@example.com", "bob@example.com"],
  },
  "acls": [
    {
      "action": "accept",
      "src": ["group:eng"],
      "dst": ["*:*"],
    },
  ],
  "ssh": [
    {
      "action": "accept",
      "src": ["autogroup:member"],
      "dst": ["autogroup:self"],
      "users": ["autogroup:nonroot", "root"],
    },
  ],
}`}
        </pre>

        <div className="divider my-2">Selectors</div>
        <ul className="text-sm text-base-content/70 list-disc list-inside space-y-1">
          <li>
            <code>*</code> - everyone / everything
          </li>
          <li>
            <code>tag:name</code> - devices with a tag
          </li>
          <li>
            <code>group:name</code> - a defined group
          </li>
          <li>
            <code>group:name@example.com</code> - a group{' '}
            <a
              className="link"
              href={docPageURL('use-cases/directory-sync', 'groups')}
              target="_blank"
              rel="noreferrer"
            >
              from your directory
            </a>
          </li>
          <li>
            <code>alice@example.com</code> - a specific user, by the email shown on the{' '}
            <Link className="link" to="/users">
              Users page
            </Link>
          </li>
          <li>
            <code>autogroup:member</code> - every user&rsquo;s devices,{' '}
            <code>autogroup:tagged</code> - tagged devices
          </li>
          <li>
            <code>autogroup:self</code> - the user&rsquo;s own devices (as a destination)
          </li>
          <li>
            <code>host:port</code> or <code>host:*</code> - a destination
          </li>
        </ul>
      </div>
    </div>
  )
}

export default function AccessControl() {
  usePageTitle('Access Control')
  const queryClient = useQueryClient()
  const query = useQuery({
    queryKey: ['acl'],
    queryFn: ({ signal }) => getAccessControlPolicy(signal),
  })
  const savedContent = query.data?.content ?? ''
  const canManage = query.data?.canManage ?? false
  // draft holds unsaved edits, so a refetch never overwrites them.
  const [draft, setDraft] = useState<string | null>(null)
  const content = draft ?? savedContent
  const [showDiff, setShowDiff] = useState(false)

  const save = useMutation({
    mutationFn: updateAccessControlPolicy,
    onSuccess: (_, saved) => {
      queryClient.setQueryData<AccessControlResponse>(
        ['acl'],
        (old) => old && { ...old, content: saved, warnings: [] },
      )
      void queryClient.invalidateQueries({ queryKey: ['acl'] })
      setDraft(null)
    },
  })
  const format = useMutation({
    mutationFn: formatHuJSON,
    onSuccess: (res) => setDraft(res.content),
  })
  const check = useMutation({ mutationFn: checkAccessControlPolicy })
  const checking = check.isPending
  const saving = save.isPending
  const formatting = format.isPending
  const success = save.isSuccess
  const failure = save.error ?? check.error ?? format.error ?? query.error
  const error = failure ? errorMessage(failure) : null

  const handleSave = () => {
    format.reset()
    check.reset()
    save.mutate(content)
  }

  const handleCheck = () => {
    save.reset()
    format.reset()
    check.mutate(content)
  }

  const handleEdit = (value: string) => {
    save.reset()
    format.reset()
    check.reset()
    setDraft(value)
  }

  const handleFormat = () => {
    save.reset()
    check.reset()
    format.mutate(content)
  }

  const dirty = content !== savedContent

  if (query.isPending) {
    return <PageSpinner />
  }

  return (
    <div>
      <PageHeader title="Access Control" subtitle={dirty ? 'Unsaved changes' : 'Policy is saved'} />

      <ErrorAlert error={error} />
      {query.data?.warnings.map((warning) => (
        <div key={warning} role="alert" className="alert alert-warning mb-4">
          <span className="whitespace-pre-wrap break-words">{warning}</span>
        </div>
      ))}
      {check.isSuccess && (
        <div role="alert" className="alert alert-success mb-4">
          <span>Policy is valid and all its tests pass.</span>
        </div>
      )}
      {success && (
        <div role="alert" className="alert alert-success mb-4">
          <span>Policy saved.</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2">
          <div className="card bg-base-100 shadow h-full">
            <div className="card-body">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <h2 className="card-title">Policy file (acl.hujson)</h2>
                <div className="flex flex-wrap items-center gap-2">
                  {canManage && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      disabled={!dirty}
                      onClick={() => setShowDiff(true)}
                    >
                      View diff
                    </button>
                  )}
                  {canManage && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      disabled={formatting}
                      onClick={handleFormat}
                    >
                      {formatting ? (
                        <span className="loading loading-spinner loading-xs"></span>
                      ) : null}
                      <AlignLeft className="size-3.5" aria-hidden="true" />
                      Format
                    </button>
                  )}
                  {canManage && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      disabled={checking}
                      onClick={handleCheck}
                    >
                      {checking ? (
                        <span className="loading loading-spinner loading-xs"></span>
                      ) : null}
                      <FlaskConical className="size-3.5" aria-hidden="true" />
                      Run tests
                    </button>
                  )}
                  {canManage && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={saving || !dirty}
                      onClick={handleSave}
                    >
                      {saving ? <span className="loading loading-spinner loading-xs"></span> : null}
                      <Save className="size-3.5" aria-hidden="true" />
                      Save
                    </button>
                  )}
                </div>
              </div>
              <LineNumberedTextarea value={content} readOnly={!canManage} onChange={handleEdit} />
              {!canManage && (
                <p className="text-sm text-base-content/60 mt-2">
                  Only owners and admins can edit the access control policy.
                </p>
              )}
              {showDiff && (
                <DiffModal
                  onClose={() => setShowDiff(false)}
                  savedContent={savedContent}
                  content={content}
                />
              )}
            </div>
          </div>
        </div>

        <div className="lg:col-span-1">
          <Cheatsheet />
        </div>
      </div>
    </div>
  )
}
