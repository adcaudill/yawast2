package apps

import (
	"encoding/json"
	"fmt"
	"io"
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
)

var airflowEcho = regexp.MustCompile(`echo (yawast-[0-9a-f]+)-\$\(\((\d+)\*(\d+)\)\)`)

// airflowSite is Airflow 1.x under /airflow/ (base_url): the API open or
// not, the example DAG's command injectable or fixed. A triggered run
// "runs" at once, its log holding what the shell would print.
type airflowSite struct {
	apiOpen, injectable bool
	mu                  sync.Mutex
	paused              bool
	log                 string
	unpaused, repaused  int
}

func (s *airflowSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	const api = "/airflow/api/experimental/"
	switch p := r.URL.Path; {
	case p == "/":
		http.Redirect(w, r, "/airflow/admin/", http.StatusFound)
	case p == "/airflow/admin/":
		fmt.Fprint(w, `<html><head><title>Airflow - DAGs</title></head><body><img src="/static/pin_100.png">`+
			`<a href="https://airflow.apache.org/docs/1.10.10">Docs</a></body></html>`)
	case strings.HasPrefix(p, api) && !s.apiOpen:
		http.Error(w, "Forbidden", http.StatusForbidden)
	case p == api+"test":
		fmt.Fprint(w, `{"status":"OK"}`)
	case p == api+"dags/example_trigger_target_dag/tasks/bash_task":
		cmd := `echo \"Here is the message: {{ dag_run.conf[\"message\"] if dag_run else \"\" }}\" `
		if !s.injectable {
			cmd = `echo \"Here is the message: '$message'\"`
		}
		fmt.Fprintf(w, `{"bash_command":"%s","env":"None"}`, cmd)
	case p == api+"dags/example_trigger_target_dag/paused":
		fmt.Fprintf(w, `{"is_paused":%v}`, s.paused)
	case p == api+"dags/example_trigger_target_dag/paused/false":
		s.paused, s.unpaused = false, s.unpaused+1
		fmt.Fprint(w, `{"response":"ok"}`)
	case p == api+"dags/example_trigger_target_dag/paused/true":
		s.paused, s.repaused = true, s.repaused+1
		fmt.Fprint(w, `{"response":"ok"}`)
	case p == api+"dags/example_trigger_target_dag/dag_runs" && r.Method == http.MethodPost:
		var body struct {
			Conf map[string]string `json:"conf"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		s.log = "Running command: " + body.Conf["message"]
		if m := airflowEcho.FindStringSubmatch(body.Conf["message"]); m != nil && s.injectable && !s.paused {
			a, _ := strconv.Atoi(m[2])
			c, _ := strconv.Atoi(m[3])
			s.log += fmt.Sprintf("\nOutput: %s-%d", m[1], a*c)
		}
		fmt.Fprint(w, `{"execution_date":"2026-12-17T11:25:14+00:00"}`)
	case p == api+"dags/example_trigger_target_dag/dag_runs/2026-12-17T11:25:14+00:00/tasks/bash_task":
		fmt.Fprint(w, `{"state":"success"}`)
	case p == "/airflow/admin/airflow/get_logs_with_metadata":
		_ = json.NewEncoder(w).Encode(map[string]any{"message": s.log})
	default:
		http.NotFound(w, r)
	}
}

func runAirflow(t *testing.T, s *airflowSite, level engine.Intrusiveness) map[string]string {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/", level, recon.Root{}, discovery.Crawl{MaxPages: 20}, Airflow{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		got[f.RuleID] = f.Confidence.String()
	}
	return got
}

func TestAirflow(t *testing.T) {
	airflowPoll = 10 * time.Millisecond
	for _, tt := range []struct {
		name                string
		apiOpen, injectable bool
		level               engine.Intrusiveness
		want                map[string]string
	}{
		{"vulnerable, safe", true, true, engine.Safe,
			map[string]string{ruleAirflowAPI: "certain", ruleAirflowDAG: "firm"}},
		{"vulnerable, dangerous", true, true, engine.Dangerous,
			map[string]string{ruleAirflowAPI: "certain", ruleAirflowDAG: "certain"}},
		{"API open, DAG fixed", true, false, engine.Dangerous, map[string]string{ruleAirflowAPI: "certain"}},
		{"API closed", false, true, engine.Dangerous, map[string]string{}},
	} {
		s := &airflowSite{apiOpen: tt.apiOpen, injectable: tt.injectable, paused: true}
		got := runAirflow(t, s, tt.level)
		if fmt.Sprint(got) != fmt.Sprint(tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
		if tt.level == engine.Dangerous && tt.apiOpen && tt.injectable && (s.unpaused != 1 || s.repaused != 1 || !s.paused) {
			t.Errorf("%s: unpaused %d, paused again %d, paused now %v", tt.name, s.unpaused, s.repaused, s.paused)
		}
		if tt.level == engine.Safe && s.unpaused != 0 {
			t.Errorf("%s: unpaused the DAG below dangerous", tt.name)
		}
	}
}
