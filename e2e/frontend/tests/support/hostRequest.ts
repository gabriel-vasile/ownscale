import { readFileSync } from 'node:fs'
import { lookup } from 'node:dns/promises'
import { request } from 'node:https'
import { baseURL, caFile } from '../connectivity/environment'

// getHost GETs https://hostname/path. It connects to the console's address
// with hostname as SNI and Host, so per-org hostnames don't need /etc/hosts
// entries. The certificate is validated against the local dev CA, or the
// system store on public stacks (no caFile).
export async function getHost(
  hostname: string,
  path = '/',
): Promise<{ status: number; body: string }> {
  const consoleURL = new URL(baseURL)
  const { address } = await lookup(consoleURL.hostname)
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: address,
        port: consoleURL.port || 443,
        path,
        servername: hostname,
        headers: { Host: hostname },
        ca: caFile ? readFileSync(caFile) : undefined,
        timeout: 15_000,
      },
      (res) => {
        let body = ''
        res.setEncoding('utf8')
        res.on('data', (chunk: string) => (body += chunk))
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body }))
      },
    )
    req.on('timeout', () => req.destroy(new Error(`GET https://${hostname}${path} timed out`)))
    req.on('error', reject)
    req.end()
  })
}
