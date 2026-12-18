package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var geoCast = regexp.MustCompile(`CAST\(\('(\w+)'\|\|'(\w+)'\|\|\((\d+)\*(\d+)\)\) AS integer\)`)

// geoServerSQLiSite is GeoServer with a demo shapefile layer and a PostGIS
// one; vulnerable passes strStartsWith's string to SQL unescaped.
func geoServerSQLiSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch q.Get("request") {
		case "GetCapabilities":
			fmt.Fprint(w, `<WFS_Capabilities><FeatureType xmlns:ne="x"><Name>ne:countries</Name></FeatureType>`+
				`<FeatureType xmlns:lab="y"><Name>lab:example</Name></FeatureType></WFS_Capabilities>`)
		case "DescribeFeatureType":
			fmt.Fprint(w, `<xsd:schema><xsd:element maxOccurs="1" name="name" type="xsd:string"/></xsd:schema>`)
		case "GetFeature":
			// CQL's doubled quotes reach the SQL single.
			sql := regexp.MustCompile(`''`).ReplaceAllString(q.Get("CQL_FILTER"), "'")
			if m := geoCast.FindStringSubmatch(sql); m != nil && vulnerable && q.Get("typeName") == "lab:example" {
				var a, b int64
				_, _ = fmt.Sscan(m[3], &a)
				_, _ = fmt.Sscan(m[4], &b)
				fmt.Fprintf(w, `<ServiceException>ERROR: invalid input syntax for type integer: "%s%s%d"</ServiceException>`, m[1], m[2], a*b)
				return
			}
			fmt.Fprint(w, `<wfs:FeatureCollection/>`)
		default:
			fmt.Fprint(w, "<html>GeoServer</html>")
		}
	})
}

func TestGeoServerSQLi(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(geoServerSQLiSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/geoserver/", engine.Safe, recon.Root{}, GeoServerSQLi{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleGeoServerSQLi
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
