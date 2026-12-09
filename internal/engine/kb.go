package engine

import "sync"

// Key is a typed knowledge-base key. Declare keys as package-level variables
// (see internal/facts) so producers and consumers share the type.
type Key[T any] struct{ name string }

// NewKey creates a key. Names must be unique across the program.
func NewKey[T any](name string) Key[T] { return Key[T]{name: name} }

func (k Key[T]) String() string { return k.name }

// KB is the per-scan knowledge base: facts published by earlier phases
// (fingerprints, crawled pages, injection points) for use by later ones.
// It is safe for concurrent use.
type KB struct {
	mu   sync.RWMutex
	vals map[string]any
}

// NewKB returns an empty knowledge base.
func NewKB() *KB { return &KB{vals: map[string]any{}} }

// Set stores v under k, replacing any previous value.
func Set[T any](kb *KB, k Key[T], v T) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	kb.vals[k.name] = v
}

// Get returns the value under k.
func Get[T any](kb *KB, k Key[T]) (T, bool) {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	v, ok := kb.vals[k.name].(T)
	return v, ok
}

// Append adds items to the slice stored under k.
func Append[T any](kb *KB, k Key[[]T], items ...T) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	cur, _ := kb.vals[k.name].([]T)
	kb.vals[k.name] = append(cur, items...)
}

// Slice returns a copy of the slice stored under k.
func Slice[T any](kb *KB, k Key[[]T]) []T {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	cur, _ := kb.vals[k.name].([]T)
	return append([]T(nil), cur...)
}

// GetOrInit returns the value under k, storing init() there first if there
// is none. init runs under the knowledge base's lock: keep it cheap (make
// a container, not do the work).
func GetOrInit[T any](kb *KB, k Key[T], init func() T) T {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	if v, ok := kb.vals[k.name].(T); ok {
		return v
	}
	v := init()
	kb.vals[k.name] = v
	return v
}
