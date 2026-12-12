package storing

import "testing"

func TestIDField(t *testing.T) {
	for name, want := range map[string]bool{"user_id": true, "id": true, "repoId": true, "item[id]": true, "uuid": true,
		"full_name": false, "comment": false, "valid": false, "video": false, "paid": false} {
		if IDField.MatchString(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}

func TestPasswordName(t *testing.T) {
	for name, want := range map[string]bool{"password": true, "password_new": true, "password_conf": true, "pass": true,
		"passwd": true, "pwd": true, "user[password]": true, "passphrase": true, "pass1": true,
		"user_password[plainPassword][first]": true, "user_password[plainPassword][second]": true, "newPassword": true,
		"user_password[_token]": true, // the password form's own token, in its group: the form is left alone either way
		"passage":               false, "compass": false, "passport_no": false, "bypass": false, "comment": false} {
		if passwordName.MatchString(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}
