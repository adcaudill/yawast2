package discovery_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// scriptedLogin renders sign-in inputs with no <form>, and posts JSON with
// fetch when the button is clicked. With a token, each request carries a
// single-use value from /api/token, as anti-CSRF schemes do.
const scriptedLogin = `(function () {
  var root = document.getElementById("root");
  root.innerHTML = '<div class="login"><label>Username <input id="u" type="text"></label>' +
    '<label>Password <input id="p" type="password"></label><button id="go">Sign in</button><p id="msg"></p></div>';
  document.getElementById("go").addEventListener("click", function () {
    var send = function (token) {
      var headers = {"Content-Type": "application/json"};
      if (token) headers["X-Request-Token"] = token;
      fetch("/api/login", {method: "POST", headers: headers,
        body: JSON.stringify({credentials: {username: document.getElementById("u").value, password: document.getElementById("p").value}})})
        .then(function (r) { return r.json(); }).then(function (j) { document.getElementById("msg").textContent = j.error; });
    };
    if (TOKEN) { fetch("/api/token").then(function (r) { return r.text(); }).then(send); } else { send(""); }
  });
})();`

func newLoginSPA(t *testing.T, token bool) *httptest.Server {
	var mu sync.Mutex
	issued, n := map[string]bool{}, 0
	mux := http.NewServeMux()
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, strings.Replace(scriptedLogin, "TOKEN", fmt.Sprint(token), 1))
	})
	mux.HandleFunc("GET /api/token", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		n++
		tok := fmt.Sprintf("tok%d", n)
		issued[tok] = true
		fmt.Fprint(w, tok)
	})
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if token {
			mu.Lock()
			tok := r.Header.Get("X-Request-Token")
			ok := issued[tok]
			delete(issued, tok) // single use
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"invalid request token"}`)
				return
			}
		}
		var body struct {
			Credentials struct{ Username string } `json:"credentials"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Credentials.Username == "admin" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"Incorrect password."}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"error":"No account with that username."}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, spaShell)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func notes(rep *finding.Report) string {
	var out []string
	for _, c := range rep.Checks {
		out = append(out, c.Notes...)
	}
	return strings.Join(out, "\n")
}

func TestScriptedLogin(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv := newLoginSPA(t, false)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 5}, discovery.Render{}, auth.UserEnum{})
	if !browserAvailable(rep) {
		t.Skip("no browser")
	}
	f := enginetest.Find(rep, "auth.user-enum.response")
	if len(f) != 1 || f[0].Location.Parameter != "credentials.username" || f[0].Location.ParameterIn != "body-json" ||
		f[0].Evidence.Data["username"] != "admin" {
		t.Errorf("findings: %+v\nnotes: %s", f, notes(rep))
	}
}

func TestScriptedLoginWithToken(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv := newLoginSPA(t, true)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 5}, discovery.Render{}, auth.UserEnum{})
	if !browserAvailable(rep) {
		t.Skip("no browser")
	}
	if f := enginetest.Find(rep, "auth.user-enum.response"); len(f) != 0 {
		t.Errorf("a replay with a spent token proves nothing: %+v", f)
	}
	if !strings.Contains(notes(rep), "could not be replayed (status 403, the browser got 404") {
		t.Errorf("notes: %s", notes(rep))
	}
}
