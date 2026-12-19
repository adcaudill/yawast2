package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// kafkaUIProduct is the filter kafkaUIFilter sends.
var kafkaUIProduct = regexp.MustCompile(`^(\d+) \* (\d+) == (\d+)$`)

// TestKafkaUI: a message search that evaluates the Groovy filter (the
// message for the true product, none for the false) is reported; one that
// returns nothing for either isn't.
func TestKafkaUI(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/clusters":
				fmt.Fprint(w, `[{"name":"lab","status":"online"}]`)
			case "/api/clusters/lab/topics":
				fmt.Fprint(w, `{"topics":[{"name":"__consumer_offsets","internal":true,"segmentSize":10},{"name":"orders","segmentSize":94}]}`)
			case "/api/clusters/lab/topics/orders/messages":
				fmt.Fprintln(w, `data:{"type":"PHASE"}`)
				m := kafkaUIProduct.FindStringSubmatch(r.URL.Query().Get("q"))
				if vulnerable && m != nil {
					a, _ := strconv.Atoi(m[1])
					b, _ := strconv.Atoi(m[2])
					if p, _ := strconv.Atoi(m[3]); a*b == p {
						fmt.Fprintln(w, `data:{"type":"MESSAGE","message":{"content":"apple"}}`)
					}
				}
				fmt.Fprintln(w, `data:{"type":"DONE"}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, KafkaUI{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleKafkaUIGroovy)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
