package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestMONAILabel: a MONAI Label that keeps an upload's name as given (its
// ../ included) is reported, and the image deleted; one that keeps only
// the base name isn't (and its image is deleted too).
func TestMONAILabel(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		stored := map[string]bool{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.URL.Path == "/info/":
				fmt.Fprint(w, `{"name":"MONAILabel - Radiology (0.8.5)","version":"0.8.5"}`)
			case r.URL.Path == "/datastore/image" && r.Method == http.MethodPut:
				if _, _, err := r.FormFile("file"); err != nil {
					http.Error(w, "no file", http.StatusUnprocessableEntity)
					return
				}
				id := r.URL.Query().Get("image")
				if !vulnerable {
					id = path.Base(id)
				}
				stored[id] = true
				_ = json.NewEncoder(w).Encode(map[string]string{"image": id})
			case r.URL.Path == "/datastore/image" && r.Method == http.MethodDelete:
				delete(stored, r.URL.Query().Get("id"))
				fmt.Fprint(w, `{}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, MONAILabel{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleMONAILabelUpload)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
		if len(stored) != 0 {
			t.Errorf("vulnerable %v: images left %v", vulnerable, stored)
		}
	}
}
