package apidesc

import (
	"fmt"
	"testing"
)

// TestExampleValues: a value fits a pattern without anchors, a list whose
// pattern is its items' too (Kimai's users[]); and a body with more fields
// than are sent keeps those it requires.
func TestExampleValues(t *testing.T) {
	t.Parallel()
	r := &resolver{}
	for _, c := range []struct {
		schema map[string]any
		want   string
	}{
		{map[string]any{"type": "string", "pattern": `\d+`, "default": nil}, "1"},
		{map[string]any{"type": "string", "pattern": `ASC|DESC`}, "ASC"},
		{map[string]any{"type": "array", "items": []any{}, "default": []any{}, "pattern": `\d+`}, "1"},
		{map[string]any{"type": "string"}, "test"},
	} {
		if got := scalarString(r.example(c.schema, 0)); got != c.want {
			t.Errorf("%v: %q, want %q", c.schema, got, c.want)
		}
	}
	props := map[string]any{"zone": map[string]any{"type": "string"}}
	for i := range maxProperties + 5 {
		props[fmt.Sprintf("a%02d", i)] = map[string]any{"type": "string"}
	}
	body, _ := r.example(map[string]any{"type": "object", "required": []any{"zone"}, "properties": props}, 0).(map[string]any)
	if body["zone"] == nil || len(body) != maxProperties {
		t.Errorf("the required field is missing, or %d fields sent", len(body))
	}
}
