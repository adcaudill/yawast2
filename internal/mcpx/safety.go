package mcpx

import "github.com/adcaudill/yawast2/internal/apisample"

// Safety is what calling a tool may do.
type Safety int

// Safeties, from safest.
const (
	// ReadOnly: annotated readOnlyHint, and named like a read. Called at
	// every level.
	ReadOnly Safety = iota
	// Write: anything else that isn't Destructive. Called at the intrusive
	// level, through the safety filter.
	Write
	// Destructive: annotated destructiveHint, or named like a deletion.
	// Never called unless --destructive.
	Destructive
)

func (s Safety) String() string {
	switch s {
	case ReadOnly:
		return "read-only"
	case Write:
		return "write"
	}
	return "destructive"
}

// Classify says what calling a tool may do. A tool is read-only only when
// the server says so (readOnlyHint) and its name agrees (no write or delete
// verb, though it needn't have a read verb: "weather");
// destructive when the server says so or its name has
// a delete verb; a write otherwise. A tool without annotations is never
// read-only: the specification's defaults are that a tool may change and
// destroy things.
func Classify(t Tool) Safety {
	destructiveName, writeName, _ := apisample.Verbs(t.Name)
	a := t.Annotations
	switch {
	case destructiveName:
		return Destructive
	case a != nil && a.DestructiveHint != nil && *a.DestructiveHint && (a.ReadOnlyHint == nil || !*a.ReadOnlyHint):
		return Destructive
	case a != nil && a.ReadOnlyHint != nil && *a.ReadOnlyHint && !writeName:
		return ReadOnly
	}
	return Write
}
