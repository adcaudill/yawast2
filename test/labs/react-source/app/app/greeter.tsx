'use client'
import { useState } from 'react'
import { greet } from './actions'

export function Greeter() {
  const [message, setMessage] = useState('')
  return (<form action={async (data) => setMessage((await greet(String(data.get('name')))).message)}>
    <input name="name" defaultValue="friend" /><button>Greet</button><p>{message}</p>
  </form>)
}
