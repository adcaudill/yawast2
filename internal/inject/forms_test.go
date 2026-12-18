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

// TestFromFormFills: a form's empty visible fields are filled as a person
// would (a text field named age with a number, an email with an address),
// so a field is tested with the rest valid (Struts' showcase, S2-048);
// hidden fields and filled ones keep their values.
func TestFromFormFills(t *testing.T) {
	action, _ := url.Parse("https://example.com/save")
	f := htmlx.Form{Method: "POST", Action: action, Fields: []htmlx.Field{
		{Name: "name", Type: "text"},
		{Name: "age", Type: "text"},
		{Name: "contact_email", Type: "text"},
		{Name: "description", Type: "textarea"},
		{Name: "token", Type: "hidden"},
		{Name: "city", Type: "text", Value: "Lyon"},
	}}
	pts := FromForm(f, "x")
	if len(pts) == 0 {
		t.Fatal("no points")
	}
	b := pts[0].Body
	for k, want := range map[string]string{"name": "yawast", "age": "1", "contact_email": "yawast@example.com",
		"description": "yawast", "token": "", "city": "Lyon"} {
		if got := b.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}
