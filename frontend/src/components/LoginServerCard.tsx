import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { errorMessage, getLoginServer, updateLoginServer } from '../api'
import { useAuth } from '../authContext'
import { useConfirm } from '../lib/confirm'
import { docPageURL } from '../lib/faq'
import { rawTextProps } from '../lib/inputProps'
import { CopyIcon } from './CopyButton'
import { ErrorAlert } from './ui'

// LoginServerCard lets managers change the login server until the first
// device joins. Devices keep the URL they joined with, so it's fixed after.
// deviceCount refetches it when devices join or leave.
export default function LoginServerCard({ deviceCount }: { deviceCount: number }) {
  const { refresh } = useAuth()
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const [subdomain, setSubdomain] = useState('')
  const query = useQuery({
    queryKey: ['loginServer', deviceCount],
    queryFn: ({ signal }) => getLoginServer(signal),
  })
  const change = useMutation({
    mutationFn: updateLoginServer,
    onSuccess: async () => {
      setSubdomain('')
      await Promise.all([refresh(), queryClient.invalidateQueries({ queryKey: ['loginServer'] })])
    },
  })
  const info = query.data
  // Once devices joined, the login server is shown in the account menu.
  if (!info || info.hasMachines) return null

  const preview = `https://${subdomain || 'yourname'}.${info.baseDomain}`
  const submit = async () => {
    const consequences = [
      `${info.loginServer} stops working right away, and someone else can take it.`,
      'Your tailnet name and settings stay the same.',
    ]
    if (info.preAuthKeys > 0) {
      consequences.push(
        `${info.preAuthKeys} pre-auth ${info.preAuthKeys === 1 ? 'key keeps' : 'keys keep'} working, but scripts that pass the old login server need the new one.`,
      )
    }
    const ok = await confirm({
      title: `Change the login server to ${preview}?`,
      consequences,
      confirmLabel: 'Change',
    })
    if (ok) change.mutate(subdomain)
  }

  return (
    <div className="card bg-base-100 shadow mt-8">
      <div className="card-body">
        <h2 className="card-title text-base">Login server</h2>
        <div className="flex items-center gap-1">
          <code className="font-mono text-sm break-all">{info.loginServer}</code>
          <CopyIcon text={info.loginServer} label="login server" />
        </div>
        <p className="text-sm text-base-content/70">
          Devices join your tailnet through this URL. You can pick a friendlier one until the first
          device joins; after that it's fixed, as devices keep using the URL they joined with.{' '}
          <a
            className="link"
            href={docPageURL('use-cases/organizations', 'login-server')}
            target="_blank"
            rel="noreferrer"
          >
            Naming rules
          </a>
          .
        </p>
        <ErrorAlert error={change.error ? errorMessage(change.error) : null} />
        {info.reason ? (
          <p className="text-sm text-base-content/70">
            {info.reason.charAt(0).toUpperCase() + info.reason.slice(1)}.
          </p>
        ) : (
          <form
            className="flex flex-col gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              void submit()
            }}
          >
            <div className="flex flex-wrap items-center gap-2">
              <label className="input input-bordered input-sm w-full sm:w-auto">
                <span className="opacity-60">https://</span>
                <input
                  {...rawTextProps}
                  type="text"
                  aria-label="New login server name"
                  placeholder={info.subdomain}
                  pattern="[a-z0-9]{4,20}"
                  title="4 to 20 lowercase letters and digits"
                  required
                  value={subdomain}
                  onChange={(e) => setSubdomain(e.target.value.toLowerCase())}
                />
                <span className="opacity-60">.{info.baseDomain}</span>
              </label>
              <button
                type="submit"
                className="btn btn-sm btn-outline"
                disabled={change.isPending || subdomain === '' || subdomain === info.subdomain}
              >
                Change
              </button>
            </div>
            <p className="text-xs opacity-60">
              4 to 20 lowercase letters and digits. {info.changesLeft}{' '}
              {info.changesLeft === 1 ? 'change' : 'changes'} left.
            </p>
          </form>
        )}
      </div>
    </div>
  )
}
