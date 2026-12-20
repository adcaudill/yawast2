package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestRocketChat: getPasswordPolicy that answers an object token like a
// string ("Invalid user") is reported; one that wants a string ("Match
// error") isn't.
func TestRocketChat(t *testing.T) {
	t.Parallel()
	answer := func(inner map[string]any) string {
		b, _ := json.Marshal(inner)
		out, _ := json.Marshal(map[string]any{"message": string(b), "success": true})
		return string(out)
	}
	invalid := answer(map[string]any{"msg": "result", "id": "1", "error": map[string]any{"error": "error-invalid-user",
		"message": "Invalid user [error-invalid-user]", "errorType": "Meteor.Error"}})
	match := answer(map[string]any{"msg": "result", "id": "1", "error": map[string]any{"error": "",
		"message": "Match error: Expected string, got object in field token"}})
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/info":
				fmt.Fprint(w, `{"version":"3.12.1","success":true}`)
			case "/api/v1/method.callAnon/getPasswordPolicy":
				var outer struct {
					Message string `json:"message"`
				}
				_ = json.NewDecoder(r.Body).Decode(&outer)
				var m struct {
					Params []map[string]any `json:"params"`
				}
				_ = json.Unmarshal([]byte(outer.Message), &m)
				if len(m.Params) > 0 {
					if _, isString := m.Params[0]["token"].(string); !isString && !vulnerable {
						fmt.Fprint(w, match)
						return
					}
				}
				fmt.Fprint(w, invalid)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, RocketChat{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleRocketChatPolicy)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
