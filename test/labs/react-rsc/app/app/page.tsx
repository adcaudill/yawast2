import Link from 'next/link'

export default function Home() {
  return (<main><h1>RSC lab</h1><p><Link href="/report?q=hello">Report</Link> <Link href="/report-edge?q=hello">Edge</Link></p></main>)
}
