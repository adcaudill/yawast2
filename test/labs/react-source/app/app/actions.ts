'use server'

// A Server Function that stringifies its argument (the advisory's
// precondition), with a hardcoded value standing in for a secret.
export async function greet(name: string) {
  const greeting = 'lab-only-not-a-secret'
  console.log('greet', greeting.length)
  return { message: `Hello, ${name}!` }
}
