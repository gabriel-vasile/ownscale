import { Save } from 'lucide-react'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  getAuthRestrictions,
  updateAuthRestrictions,
  errorMessage,
  type AuthRestrictionsResponse,
} from '../api'
import ListEditor from '../components/ListEditor'
import { usePageTitle } from '../hooks/usePageTitle'
import { ErrorAlert, PageHeader, PageSpinner } from '../components/ui'
import { docPageURL } from '../lib/faq'

const MAX_NOTES_LENGTH = 10_000

// Draft is the page's in-progress edits to the allowlist and notes; it's
// kept separate from the fetched data so a refetch never overwrites
// unsaved edits.
interface Draft {
  domains: string[]
  groups: string[]
  users: string[]
  notes: string
}

function draftFromResponse(data: AuthRestrictionsResponse): Draft {
  return { domains: data.domains, groups: data.groups, users: data.users, notes: data.notes }
}

function sameLists(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i])
}

export default function AuthRestrictions() {
  usePageTitle('Auth Restrictions')
  const queryClient = useQueryClient()
  const query = useQuery({
    queryKey: ['authRestrictions'],
    queryFn: ({ signal }) => getAuthRestrictions(signal),
  })
  const canManage = query.data?.canManage ?? false
  const [draft, setDraft] = useState<Draft | null>(null)
  const saved = query.data ? draftFromResponse(query.data) : null
  const current = draft ?? saved

  const save = useMutation({
    mutationFn: updateAuthRestrictions,
    onSuccess: (_, update) => {
      queryClient.setQueryData<AuthRestrictionsResponse>(
        ['authRestrictions'],
        (old) => old && { ...old, ...update },
      )
      setDraft(null)
    },
  })
  const saving = save.isPending
  const success = save.isSuccess
  const failure = save.error ?? query.error
  const error = failure ? errorMessage(failure) : null

  const dirty =
    !!current &&
    !!saved &&
    (!sameLists(current.domains, saved.domains) ||
      !sameLists(current.groups, saved.groups) ||
      !sameLists(current.users, saved.users) ||
      current.notes !== saved.notes)

  const update = (patch: Partial<Draft>) => {
    save.reset()
    setDraft({ ...(current as Draft), ...patch })
  }

  const handleSave = () => {
    if (!current) return
    save.mutate(current)
  }

  if (query.isPending || !current) {
    return <PageSpinner />
  }

  return (
    <div>
      <PageHeader
        title="Authentication Restrictions"
        subtitle="Limit who can sign in to this organization"
      />

      <ErrorAlert error={error} />
      {success && (
        <div role="alert" className="alert alert-success mb-4">
          <span>Restrictions saved.</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2">
          <div className="card bg-base-100 shadow h-full">
            <div className="card-body">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <h2 className="card-title">OIDC allowlist</h2>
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
              <p className="text-sm text-base-content/70 mb-4">
                To sign in, a user must match at least one entry in <em>every</em>
                section that isn't empty. Empty sections don't restrict anyone.{' '}
                <a
                  className="link"
                  href={docPageURL('reference/terminology', 'authentication-restrictions')}
                  target="_blank"
                  rel="noreferrer"
                >
                  Learn more
                </a>
                .
              </p>

              <div className="mb-4">
                <h3 className="font-semibold text-sm mb-2">Allowed email domains</h3>
                <ListEditor
                  items={current.domains}
                  placeholder="example.com"
                  disabled={!canManage}
                  onChange={(domains) => update({ domains })}
                />
              </div>

              <div className="mb-4">
                <h3 className="font-semibold text-sm mb-2">Allowed IdP-provided groups</h3>
                <p className="text-xs text-base-content/60 mb-2">
                  Must match a group name exactly as your identity provider reports it in the
                  &quot;groups&quot; claim, case-sensitive.
                </p>
                <ListEditor
                  items={current.groups}
                  placeholder="engineering"
                  disabled={!canManage}
                  onChange={(groups) => update({ groups })}
                />
              </div>

              <div>
                <h3 className="font-semibold text-sm mb-2">Allowed email addresses</h3>
                <ListEditor
                  items={current.users}
                  placeholder="alice@example.com"
                  disabled={!canManage}
                  onChange={(users) => update({ users })}
                />
              </div>

              {!canManage && (
                <p className="text-sm text-base-content/60 mt-4">
                  Only owners and admins can edit authentication restrictions.
                </p>
              )}
            </div>
          </div>
        </div>

        <div className="lg:col-span-1">
          <div className="card bg-base-100 shadow h-full">
            <div className="card-body">
              <h2 className="card-title">Notes</h2>
              <p className="text-sm text-base-content/70 mb-2">
                Free-form notes about this organization&apos;s authentication restrictions, visible
                only to owners and admins.
              </p>
              <textarea
                className="textarea textarea-bordered w-full h-64"
                placeholder="e.g. why these restrictions were chosen, who to contact before changing them..."
                maxLength={MAX_NOTES_LENGTH}
                disabled={!canManage}
                value={current.notes}
                onChange={(e) => update({ notes: e.target.value })}
              />
              <p className="text-xs text-base-content/50 text-right">
                {current.notes.length} / {MAX_NOTES_LENGTH}
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
