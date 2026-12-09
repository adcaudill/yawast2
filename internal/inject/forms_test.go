package inject

import (
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/htmlx"
)

// TestSafeSubmit: a form sent with its safe button, when another button
// alone makes it look destructive.
func TestSafeSubmit(t *testing.T) {
	action, _ := url.Parse("https://example.com/guestbook")
	f := htmlx.Form{Method: "POST", Action: action, Labels: []string{"Sign Guestbook", "Clear Guestbook"}, Fields: []htmlx.Field{
		{Name: "message", Type: "textarea"},
		{Name: "btnSign", Type: "submit", Value: "Sign Guestbook"},
		{Name: "btnClear", Type: "submit", Value: "Clear Guestbook"},
	}}
	pts := FromForm(f, "form@https://example.com/guestbook")
	if len(pts) != 1 || pts[0].Body.Get("btnSign") == "" || pts[0].Body.Has("btnClear") || pts[0].Hazard().Found() {
		t.Fatalf("points: %+v", pts)
	}
	// A hidden action that deletes holds the form whichever button.
	f.Fields = append(f.Fields, htmlx.Field{Name: "action", Type: "hidden", Value: "delete"})
	if pts := FromForm(f, "x"); len(pts) == 0 || !pts[0].Hazard().Found() {
		t.Errorf("a deleting form came out safe: %+v", pts)
	}
}
