'use client'

export function Chart({ first, second, label }: { first: Uint8Array; second: Uint8Array; label: string }) {
  return (<p>{label}: {first.length + second.length} bytes</p>)
}
