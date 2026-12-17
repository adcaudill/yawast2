package knownkeys

import "testing"

// Cookies Laravel 11's Encrypter produced (URL-encoded, as in a Cookie
// header).
func TestLaravel(t *testing.T) {
	for v, key := range map[string]string{
		"eyJpdiI6InZIUUdkMVVQS29tUlAyT0w0UGxaSUE9PSIsInZhbHVlIjoiYVc1aGVvb3I4KzNBVjd6UlJnYXBNVmVZc3B3ajN2eHdUR29hQ1VqaUMyOD0iLCJtYWMiOiI3MDZiY2RjODUzMDlmZDRjOTZlMzg0ZDQxNTdiYzVkMDk0NWI1NzUwNDhhOWI5NDc1ZmQyZWExOGUwM2ZlYjIxIiwidGFnIjoiIn0%3D": "SomeRandomStringOf32CharsExactly",
		"eyJpdiI6IldkYWRWZlNmdXFSTnNtaUxCWGlLOEE9PSIsInZhbHVlIjoiZ2UybzZNYStNb2pDZEdhMmJ0UTY3MTJnaVZHdTNjM1lNMEVjd0ZNSDRBRT0iLCJtYWMiOiI3MDUyZmMwNjY3MDgzM2I3NTAwOGFmZTQxOGNlNTJhNzc5M2Q0ODdjNjgxMzMyOWZhYTYyZDY4MmZhYThhOTIwIiwidGFnIjoiIn0%3D": "base64:RR++yx2rJ9kdxbdh3+AmbHLDQu+Q76i++co9Y8ybbno=",
		"eyJpdiI6Imp0TTlhNVcrNGpNOVNXQkdBL3dnMGc9PSIsInZhbHVlIjoiOE1HZjZFb3puSHhUZjFYSGpjd3o5NzU3ZGw1bE1hVkpPaDNoNE9GRmlJVT0iLCJtYWMiOiIyYjViMGE5MzBiNDgwYWM4ODUyYzViNmFjOWZmOWFkYTZhNmIwNmFhMWYyYjg3MWNkN2RmZjQ5YjkwYWNmOGEwIiwidGFnIjoiIn0%3D": "SomeRandomString",
	} {
		if m, ok := LaravelKey(v); !ok || m.Key.Secret != key {
			t.Errorf("%s...: %+v %v", v[:20], m, ok)
		}
	}
	if _, ok := LaravelKey("eyJhIjoxfQ%3D%3D"); ok {
		t.Error("not a Laravel value, verified")
	}
}
