package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// geoServerSite is GeoServer's WFS: a property name evaluated (vulnerable)
// or taken as a name.
func geoServerSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/geoserver/wfs" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		switch q.Get("request") {
		case "GetCapabilities":
			fmt.Fprint(w, `<wfs:WFS_Capabilities><FeatureTypeList><FeatureType xmlns:sf="x"><Name>sf:archsites</Name></FeatureType></FeatureTypeList></wfs:WFS_Capabilities>`)
		case "GetPropertyValue":
			msg := "No such attribute: " + q.Get("valueReference")
			if vulnerable && q.Get("valueReference") == "java.util.Locale.getDefault()" {
				msg = "java.lang.ClassCastException: class java.util.Locale cannot be cast to class org.opengis.feature.type.AttributeDescriptor"
			}
			fmt.Fprintf(w, `<ows:ExceptionReport><ows:Exception><ows:ExceptionText>%s</ows:ExceptionText></ows:Exception></ows:ExceptionReport>`, msg)
		}
	})
}

func TestGeoServer(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(geoServerSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, GeoServer{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleGeoServerEval
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
