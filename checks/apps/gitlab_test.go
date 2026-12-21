package apps

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// gitlabTestSleep is the delay an image's annotation asks for.
var gitlabTestSleep = regexp.MustCompile(`sleep\( ?(\d+)\)`)

// TestGitLab: an upload whose DjVu annotation's sleep delays the answer
// (with the CSRF token and session of the sign-in page) is reported; one
// answered at once isn't.
func TestGitLab(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/users/sign_in":
				http.SetCookie(w, &http.Cookie{Name: "_gitlab_session", Value: "s1"}) //nolint:gosec // a test server's session cookie
				fmt.Fprint(w, `<html><title>Sign in · GitLab</title><meta name="csrf-token" content="tok123"></html>`)
			case "/uploads/user":
				if r.Header.Get("X-CSRF-Token") != "tok123" || !strings.Contains(r.Header.Get("Cookie"), "_gitlab_session=s1") {
					http.Error(w, "", http.StatusUnprocessableEntity)
					return
				}
				body, _ := io.ReadAll(r.Body)
				if m := gitlabTestSleep.FindSubmatch(body); m != nil && vulnerable && bytes.Contains(body, []byte("AT&TFORM")) {
					secs, _ := strconv.Atoi(string(m[1]))
					time.Sleep(time.Duration(secs) * time.Second)
				}
				http.Error(w, `{"message":"Failed to process image"}`, http.StatusUnprocessableEntity)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, GitLab{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleGitLabExiftool)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestGitLabDjVu: the image's chunk lengths hold for every delay (its
// annotation is always 51 bytes).
func TestGitLabDjVu(t *testing.T) {
	t.Parallel()
	for _, secs := range []int{0, 3, 10, 99} {
		img := gitlabDjVu(secs)
		if len(img) != 105 {
			t.Errorf("sleep(%d): %d bytes, want 105", secs, len(img))
		}
		if !bytes.Contains(img, []byte(fmt.Sprintf("sleep(%2d)", secs))) {
			t.Errorf("sleep(%d) missing", secs)
		}
	}
}

// TestGitLabLocalPath: through /repository/%66iles/, a missing file.path
// answered "local file not present" and an existing one not (the plain
// route answering both alike) is CVE-2026-85706; a release that wants a
// login first isn't reported.
func TestGitLabLocalPath(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/users/sign_in":
				fmt.Fprint(w, `<html><title>Sign in · GitLab</title><meta name="csrf-token" content="tok123"></html>`)
			case strings.Contains(r.RequestURI, "/repository/%66iles/") && vulnerable:
				_ = r.ParseForm()
				w.WriteHeader(http.StatusBadRequest)
				if r.PostForm.Get("file.path") == "/etc/passwd" {
					fmt.Fprint(w, `{"message":"400 Bad request - branch is required"}`)
					return
				}
				fmt.Fprint(w, `{"message":"400 Bad request - local file not present"}`)
			case strings.Contains(r.RequestURI, "/repository/"):
				if vulnerable {
					http.Error(w, `{"message":"400 Bad request - branch is required"}`, http.StatusBadRequest)
					return
				}
				http.Error(w, `{"message":"401 Unauthorized"}`, http.StatusUnauthorized)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, GitLab{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleGitLabLocalPath)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
