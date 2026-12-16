package web

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// clockServer answers with a Date shifted by skew, and an Age when given.
func clockServer(t *testing.T, skew time.Duration, age int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", time.Now().Add(skew).UTC().Format(http.TimeFormat))
		if age > 0 {
			w.Header().Set("Age", strconv.Itoa(age))
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/"
}

func TestClock(t *testing.T) {
	for _, c := range []struct {
		name string
		skew time.Duration
		age  int
		want string
	}{
		{"behind", -10 * time.Minute, 0, "behind"},
		{"ahead", 7 * time.Minute, 0, "ahead of"},
		{"in step", 20 * time.Second, 0, ""},
		{"a cached copy", -10 * time.Minute, 600, ""}, // ten minutes old, by its Age: in step
	} {
		rep := enginetest.Run(t, clockServer(t, c.skew, c.age), engine.Safe, Clock{})
		f := enginetest.Find(rep, ruleClockSkew)
		switch {
		case c.want == "" && len(f) != 0:
			t.Errorf("%s: reported %+v", c.name, f[0].Evidence.Data)
		case c.want != "" && (len(f) != 1 || !strings.Contains(f[0].Evidence.Data["skew"], c.want)):
			t.Errorf("%s: %+v", c.name, f)
		}
	}
}
