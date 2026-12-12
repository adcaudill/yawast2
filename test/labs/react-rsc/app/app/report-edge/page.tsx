import { Chart } from '../report/chart'

export const runtime = 'edge'

// A page whose RSC payload carries two typed arrays on one buffer, each
// larger than 2 KB (one spanning the whole buffer), and a value from the
// request: the shape CVE-2026-126187 needs.
export default async function Report({ searchParams }: { searchParams: Promise<{ q?: string }> }) {
  const { q = '' } = await searchParams
  const buffer = new ArrayBuffer(8192)
  const first = new Uint8Array(buffer).fill(65)
  const second = new Uint8Array(buffer, 4096, 4096)
  return (<main><h1>Report</h1><Chart first={first} second={second} label={q} /></main>)
}
