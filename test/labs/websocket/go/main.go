// gorilla/websocket, with a session cookie the page sets (no SameSite).
//
//	/open/ws     Upgrader{CheckOrigin: func(*http.Request) bool { return true }}:
//	             the line Stack Overflow answers suggest for "origin not allowed"
//	/checked/ws  the default Upgrader: Origin's host must be the request's (403)
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"sync"

	"github.com/gorilla/websocket"
)

var (
	mu       sync.Mutex
	visitors = map[string]string{}
)

func visitor(r *http.Request) string {
	c, err := r.Cookie("sid")
	if err != nil {
		return ""
	}
	mu.Lock()
	defer mu.Unlock()
	return visitors[c.Value]
}

func socket(up *websocket.Upgrader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := visitor(r)
		if v == "" {
			http.Error(w, "no session", http.StatusUnauthorized)
			return
		}
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return // the Upgrader answered (403 for an origin it refuses)
		}
		defer c.Close()
		_ = c.WriteJSON(map[string]any{"type": "hello", "visitor": v})
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}
}

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if visitor(r) == "" {
			b := make([]byte, 16)
			_, _ = rand.Read(b)
			sid := hex.EncodeToString(b)
			mu.Lock()
			visitors[sid] = "visitor-" + sid[:6]
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true})
		}
		fmt.Fprint(w, `<!doctype html><title>Desk</title><h1>Desk</h1><script>
const base = (location.protocol === "https:" ? "wss://" : "ws://") + location.host;
const open = new WebSocket(base + "/open/ws");
const checked = new WebSocket(base + "/checked/ws");
</script>`)
	})
	http.HandleFunc("/open/ws", socket(&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}))
	http.HandleFunc("/checked/ws", socket(&websocket.Upgrader{}))
	log.Fatal(http.ListenAndServe(":8080", nil)) //nolint:gosec // a lab
}
