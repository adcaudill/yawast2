package knownkeys

import "testing"

// Cookies ActiveSupport 7.1 produced with Chatwoot's example key (and,
// for Rails 3, Huginn's), in each format.
func TestRails(t *testing.T) {
	for v, scheme := range map[string]string{
		"+I38x62AnIVfwgftWnufcvDmkbI=--ZzSKhVUkIrPhViK0--QPvN0b8eYzVUpEcsE9pQ3Q==":                                                                   "GCM",
		"KLYgP0aOSRH9Sd7W1I2PDUzKhF0=--yoyouawDNWYruy9U--CvUT+IqBfgupJGlRyzteuA==":                                                                   "GCM",
		"SFFuaFdkTlZkeUZMM0lVZjhKT3BUUjNpYS9PTmdtN0xVNUFvVXBoM3RFbz0tLTMxV3NoSWZQMGRvcTFKTWkyU3BXamc9PQ==--eb1524cf9d18971759a9e8c53c3a684b3d1b8865": "CBC",
		"eyJzZXNzaW9uX2lkIjoiYWJjIn0=--ec78d0eaed5061dc41cb8803c19b368dae2f1729":                                                                     "Rails 3",
	} {
		m, ok := RailsSession(v)
		if !ok {
			t.Errorf("%s (%s): not verified", v[:20], scheme)
			continue
		}
		want := "replace_with_lengthy_secure_hex"
		if scheme == "Rails 3" {
			want = "REPLACE_ME_NOW!"
		}
		if m.Key.Secret != want {
			t.Errorf("%s: key %q", scheme, m.Key.Secret)
		}
	}
	if _, ok := RailsSession("KLYgP0aOSRH9Sd7W1I2PDUzKhF0=--yoyouawDNWYruy9U--CvUT+IqBfgupJGlRyzteuQ=="); ok {
		t.Error("a wrong tag verified")
	}
}
