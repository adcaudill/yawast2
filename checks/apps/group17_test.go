package apps

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// TestOllama: an /api/create that reads the path given (the errors tell an
// existing file from a missing one) is reported; one that ignores it isn't.
func TestOllama(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, "Ollama is running")
			case "/api/create":
				var body struct {
					Path string `json:"path"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				w.WriteHeader(http.StatusBadRequest)
				switch {
				case !vulnerable:
					fmt.Fprint(w, `{"error":"neither 'from' or 'files' was specified"}`)
				case body.Path == "/etc/passwd":
					fmt.Fprint(w, `{"error":"(line 1): command must be one of \"from\", \"license\""}`)
				default:
					fmt.Fprintf(w, `{"error":"error reading modelfile: open %s: no such file or directory"}`, body.Path)
				}
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Ollama{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleOllamaFiles)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// notificationXSleepIn is the delay a NotificationX type asks for.
var notificationXSleepIn = regexp.MustCompile(`SLEEP\((\d+)\)`)

// TestWordPressNotificationX: an analytics route that sleeps as the type
// asks, once today's row exists (after a plain click), is reported; one
// that doesn't sleep isn't.
func TestWordPressNotificationX(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		row := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, `<html><link rel="stylesheet" href="/wp-content/themes/x/style.css"></html>`)
			case "/wp-json/notificationx/v1":
				fmt.Fprint(w, `{"namespace":"notificationx\/v1","routes":{"\/notificationx\/v1\/analytics":{}}}`)
			case "/wp-json/notificationx/v1/analytics":
				var body map[string]string
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				had := row
				row = true
				mu.Unlock()
				if m := notificationXSleepIn.FindStringSubmatch(body["type"]); m != nil && vulnerable && had {
					n, _ := strconv.Atoi(m[1])
					time.Sleep(time.Duration(n) * time.Second)
				}
				fmt.Fprint(w, `{"success":true}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second},
			recon.Root{}, discovery.Crawl{MaxPages: 2}, WordPressNotificationX{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleNotificationX)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestGLPI: htmLawed's test page that calls the hook given (sprintf
// formats the text) is reported; one that doesn't exist isn't.
func TestGLPI(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/"+htmlawedTest || !vulnerable {
				http.NotFound(w, r)
				return
			}
			// The page's session: started, then its ID regenerated.
			w.Header().Add("Set-Cookie", "sid=first; Path=/")
			w.Header().Add("Set-Cookie", "sid=s1; Path=/")
			if r.Method == http.MethodGet {
				fmt.Fprint(w, `<html>htmLawed <input type="hidden" name="token" id="token" value="0123456789abcdef0123456789abcdef" /></html>`)
				return
			}
			_ = r.ParseForm()
			text := r.PostForm.Get("text")
			c, _ := r.Cookie("sid")
			if c != nil && c.Value == "s1" && r.PostForm.Get("sid") == "s1" && r.PostForm.Get("hhook") == "sprintf" {
				text = strings.ReplaceAll(text, "%%", "%")
			}
			fmt.Fprintf(w, "<html>htmLawed <textarea>%s</textarea><div>%s</div></html>", r.PostForm.Get("text"), text)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, GLPI{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleGLPIHtmlawed)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestZabbixSetup: a setup.php that serves the database form to a cookie
// of {"step":6} is reported; one that shows only the last step isn't.
func TestZabbixSetup(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, `<html><title>Zabbix</title><a href="zabbix.php?action=dashboard.view">x</a> Zabbix SIA</html>`)
			case "/setup.php":
				c, err := r.Cookie("zbx_session")
				switch {
				case err != nil:
					fmt.Fprint(w, "<html>You are not logged in</html>")
				case vulnerable:
					fmt.Fprint(w, `<html>Configure DB connection <input type="text" name="database" value="zabbix"></html>`)
				default:
					_ = c
					fmt.Fprint(w, "<html>Congratulations! You have successfully installed Zabbix frontend.</html>")
				}
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 2}, ZabbixSetup{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleZabbixSetup)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestFlinkUpload: at intrusive, an upload handler that writes the file
// where its name leads (and the log handler reads it back) is reported
// certain; one that refuses the name isn't reported.
func TestFlinkUpload(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		files := map[string]string{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/config":
				fmt.Fprint(w, `{"flink-version":"1.11.2"}`)
			case r.URL.Path == "/jars/upload":
				_, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
				mr := multipart.NewReader(r.Body, params["boundary"])
				part, err := mr.NextPart()
				if err != nil || !vulnerable {
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprint(w, `{"errors":["Only Jar files are allowed."]}`)
					return
				}
				b, _ := io.ReadAll(part)
				name := part.FileName()
				mu.Lock()
				files["/tmp/"+name[strings.LastIndex(name, "/")+1:]] = string(b)
				mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"errors":["Exactly 1 file must be sent, received 0."]}`)
			case strings.HasPrefix(r.URL.Path, "/jobmanager/logs/"):
				raw := r.RequestURI
				i := strings.LastIndex(raw, "%252f")
				mu.Lock()
				body, ok := files["/tmp/"+raw[i+len("%252f"):]]
				mu.Unlock()
				if !ok {
					http.NotFound(w, r)
					return
				}
				fmt.Fprint(w, body)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, Flink{})
		srv.Close()
		fs := enginetest.Find(rep, ruleFlinkUpload)
		if got := len(fs) == 1 && fs[0].Confidence == finding.ConfidenceCertain; got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, fs)
		}
	}
}

// xwikiRegisterPrint is the Groovy a registration's first name prints.
var xwikiRegisterPrint = regexp.MustCompile(`println\((\d+)\*(\d+)\)`)

// TestXWikiRegister: a registration that runs the first name's Groovy in
// its success message is reported; one that shows the name as written
// isn't.
func TestXWikiRegister(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/":
				http.Redirect(w, r, "/xwiki/bin/view/Main/", http.StatusFound)
			case r.URL.Path == "/xwiki/bin/register/XWiki/XWikiRegister" && r.Method == http.MethodGet:
				fmt.Fprint(w, `<html><form><input name="register_first_name"><input name="form_token" value="tok1"></form></html>`)
			case r.URL.Path == "/xwiki/bin/register/XWiki/XWikiRegister":
				_ = r.ParseForm()
				first := r.PostForm.Get("register_first_name")
				out := first
				if m := xwikiRegisterPrint.FindStringSubmatch(first); m != nil && vulnerable && r.PostForm.Get("form_token") == "tok1" {
					a, _ := strconv.Atoi(m[1])
					b, _ := strconv.Atoi(m[2])
					out = strconv.Itoa(a * b)
				}
				fmt.Fprintf(w, "<html>%s Yawast: Registration successful.</html>", out)
			default:
				fmt.Fprint(w, `<html data-xwiki-rest-url="/xwiki/rest/wikis/xwiki/spaces/Main/pages/WebHome"></html>`)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, XWikiRegister{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleXWikiRegister)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
