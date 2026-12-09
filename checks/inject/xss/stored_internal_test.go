package xss

import "testing"

func TestIDField(t *testing.T) {
	for name, want := range map[string]bool{"user_id": true, "id": true, "repoId": true, "item[id]": true, "uuid": true,
		"full_name": false, "comment": false, "valid": false, "video": false, "paid": false} {
		if idField.MatchString(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}
