// The lab's shared pattern on Go's regexp (RE2), which runs in linear time.
package main

import (
	"fmt"
	"net/http"
	"regexp"
	"time"
)

var name = regexp.MustCompile(`^(\w+\s?)*$`)

func main() {
	http.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		if name.MatchString(r.URL.Query().Get("q")) {
			fmt.Fprint(w, "valid")
		} else {
			fmt.Fprint(w, "invalid")
		}
	})
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<!doctype html><title>ReDoS lab: Go</title><h1>Go</h1><form action="/search"><input name="q" value="alice"><button>Search</button></form>`)
	})
	srv := &http.Server{Addr: ":8000", ReadHeaderTimeout: 10 * time.Second}
	_ = srv.ListenAndServe()
}
