import { createHash, randomUUID } from 'node:crypto'
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import type { BrowserContext, Route } from '@playwright/test'

const cacheDir = fileURLToPath(new URL('../.cache/assets/', import.meta.url))

// The SSH client's WebAssembly is left out: it is only passed through
// compressed to clients that accept zstd, which route.fetch can't decode.
const cachedPaths = /\/assets\/[^?]+\.(js|css|woff2)$/

interface Asset {
  headers: Record<string, string>
  body: string // base64
}

// Assets already checked against the server by this worker.
const fresh = new Map<string, Promise<Asset | undefined>>()

// cacheAssets serves context's console assets from a copy on disk. Each test
// starts with an empty browser cache, so it would otherwise download them all
// again.
export async function cacheAssets(context: BrowserContext): Promise<void> {
  await context.route(cachedPaths, async (route) => {
    const url = route.request().url()
    let asset = fresh.get(url)
    if (!asset) {
      asset = load(route, url)
      fresh.set(url, asset)
      // A failure must not stick for the rest of the worker.
      asset.then(
        (a) => a || fresh.delete(url),
        () => fresh.delete(url),
      )
    }
    const found = await asset
    if (!found) return route.continue()
    await route.fulfill({ headers: found.headers, body: Buffer.from(found.body, 'base64') })
  })
}

// load returns the asset at url, downloading it only if the copy on disk is
// missing or its ETag no longer matches. Asset names don't change with their
// content, so the copy can't be trusted without asking.
async function load(route: Route, url: string): Promise<Asset | undefined> {
  const file = cacheDir + createHash('sha256').update(url).digest('hex') + '.json'
  const saved: Asset | undefined = await readFile(file, 'utf8').then(
    (text) => JSON.parse(text) as Asset,
    () => undefined,
  )
  const headers: Record<string, string> = {
    ...route.request().headers(),
    'accept-encoding': 'gzip, br',
  }
  if (saved?.headers.etag) headers['if-none-match'] = saved.headers.etag
  const response = await route.fetch({ headers })
  if (response.status() === 304 && saved) return saved
  if (response.status() !== 200) return undefined

  const asset: Asset = {
    headers: response.headers(),
    body: (await response.body()).toString('base64'),
  }
  // body() is already decoded.
  delete asset.headers['content-encoding']
  delete asset.headers['content-length']
  // Renamed into place, so another worker never reads half a file.
  await mkdir(cacheDir, { recursive: true })
  const tmp = `${file}.${randomUUID()}`
  await writeFile(tmp, JSON.stringify(asset))
  await rename(tmp, file)
  return asset
}
