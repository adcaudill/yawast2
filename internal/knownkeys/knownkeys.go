// Package knownkeys holds secret keys frameworks sign or encrypt
// client-side state with that are known to be used (shipped as defaults,
// or printed in documentation, examples, and products' sample
// configuration), and verifies values against them offline: a signature
// or MAC that checks out under a key shows the server uses it.
//
// Every key comes from a primary source, named with it. The lists are
// yawast's own: keep them that way (third-party lists carry their
// licenses).
package knownkeys

// Key is a known secret and where it comes from.
type Key struct {
	Secret string
	Source string
}

// Match is a value a known key verified.
type Match struct {
	Key Key
	// Scheme is how the value was verified (an Express signed cookie, a
	// Laravel encrypted cookie, ...).
	Scheme string
}
