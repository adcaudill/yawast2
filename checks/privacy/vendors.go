package privacy

import (
	"net/url"
	"regexp"
	"strings"
)

// A vendor is a service sites send visitors' data to.
type vendor struct {
	name     string
	category string
	hosts    []string       // host names, and their subdomains
	path     *regexp.Regexp // a collection endpoint's path (and query), on any host: a vendor proxied through the site
}

// Categories.
const (
	catAnalytics = "analytics"
	catReplay    = "session replay"
	catErrors    = "error reporting"
	catRUM       = "performance monitoring"
	catAds       = "advertising"
	catSupport   = "customer messaging"
	catTags      = "tag manager"
	catOther     = "third party"
)

var vendors = []vendor{
	{"Google Analytics", catAnalytics, []string{"google-analytics.com", "analytics.google.com"},
		regexp.MustCompile(`^/(?:g/collect|[jr]/collect|collect)$`)},
	{"Google Tag Manager", catTags, []string{"googletagmanager.com"}, nil},
	{"Google Ads", catAds, []string{"doubleclick.net", "googleadservices.com", "googlesyndication.com", "google.com/pagead", "google.com/ccm"}, nil},
	{"Meta Pixel", catAds, []string{"facebook.com", "facebook.net"}, regexp.MustCompile(`^/tr/?$`)},
	{"Segment", catAnalytics, []string{"segment.io", "segment.com", "segmentapis.com"},
		regexp.MustCompile(`^/v1/(?:t|i|p|g|a|s|batch|track|identify|page|screen|group|alias)$`)},
	{"Mixpanel", catAnalytics, []string{"mixpanel.com", "mxpnl.com"}, regexp.MustCompile(`^/(?:track|engage|groups)/?$`)},
	{"Amplitude", catAnalytics, []string{"amplitude.com"}, regexp.MustCompile(`^/(?:2/httpapi|batch)$`)},
	{"Heap", catAnalytics, []string{"heapanalytics.com", "heap.io"}, nil},
	{"PostHog", catAnalytics, []string{"posthog.com"}, regexp.MustCompile(`^/(?:e|i/v0/e|s|batch|engage|capture|track)/?$`)},
	{"Pendo", catAnalytics, []string{"pendo.io"}, nil},
	{"Matomo", catAnalytics, []string{"matomo.cloud"}, regexp.MustCompile(`/(?:matomo|piwik)\.php$`)},
	{"Plausible", catAnalytics, []string{"plausible.io"}, regexp.MustCompile(`^/api/event$`)},
	{"Hotjar", catReplay, []string{"hotjar.com", "hotjar.io"}, nil},
	{"FullStory", catReplay, []string{"fullstory.com"}, regexp.MustCompile(`^/rec/(?:bundle|page)`)},
	{"LogRocket", catReplay, []string{"logrocket.io", "logrocket.com", "lr-ingest.io", "lr-ingest.com", "lr-in.com", "lr-in-prod.com"}, nil},
	{"Microsoft Clarity", catReplay, []string{"clarity.ms"}, nil},
	{"Smartlook", catReplay, []string{"smartlook.com", "smartlook.cloud"}, nil},
	{"Mouseflow", catReplay, []string{"mouseflow.com"}, nil},
	{"Lucky Orange", catReplay, []string{"luckyorange.com", "luckyorange.net"}, nil},
	{"Inspectlet", catReplay, []string{"inspectlet.com"}, nil},
	{"Crazy Egg", catReplay, []string{"crazyegg.com"}, nil},
	{"Quantum Metric", catReplay, []string{"quantummetric.com"}, nil},
	{"Contentsquare", catReplay, []string{"contentsquare.net", "contentsquare.com"}, nil},
	{"Sentry", catErrors, []string{"sentry.io", "sentry-cdn.com"}, regexp.MustCompile(`^/api/\d+/(?:envelope|store|security|minidump)/?$`)},
	{"Bugsnag", catErrors, []string{"bugsnag.com"}, nil},
	{"Rollbar", catErrors, []string{"rollbar.com"}, regexp.MustCompile(`^/api/1/item/?$`)},
	{"Raygun", catErrors, []string{"raygun.io", "raygun.com"}, nil},
	{"TrackJS", catErrors, []string{"trackjs.com"}, nil},
	{"Honeybadger", catErrors, []string{"honeybadger.io"}, nil},
	{"Airbrake", catErrors, []string{"airbrake.io"}, nil},
	{"Datadog", catRUM, []string{"datadoghq.com", "datadoghq.eu", "ddog-gov.com", "browser-intake-datadoghq.com",
		"browser-intake-datadoghq.eu", "browser-intake-us3-datadoghq.com", "browser-intake-us5-datadoghq.com",
		"browser-intake-ap1-datadoghq.com", "browser-intake-ap2-datadoghq.com", "browser-intake-ddog-gov.com"},
		regexp.MustCompile(`^/api/v2/(?:rum|logs|replay)$`)},
	{"New Relic", catRUM, []string{"nr-data.net", "newrelic.com"}, nil},
	{"Dynatrace", catRUM, []string{"dynatrace.com", "dynatracelabs.com"}, nil},
	{"Elastic APM", catRUM, nil, regexp.MustCompile(`^/intake/v[23]/rum/events$`)},
	{"Intercom", catSupport, []string{"intercom.io", "intercomcdn.com"}, nil},
	{"Zendesk", catSupport, []string{"zendesk.com", "zdassets.com"}, nil},
	{"Drift", catSupport, []string{"drift.com", "driftt.com"}, nil},
	{"HubSpot", catSupport, []string{"hubspot.com", "hs-analytics.net", "hsforms.com", "hs-scripts.com", "hubapi.com"}, nil},
	{"Klaviyo", catSupport, []string{"klaviyo.com"}, nil},
	{"Braze", catSupport, []string{"braze.com", "appboy.com"}, nil},
	{"LinkedIn Insight", catAds, []string{"ads.linkedin.com", "px.ads.linkedin.com", "snap.licdn.com"}, nil},
	{"TikTok Pixel", catAds, []string{"analytics.tiktok.com"}, nil},
	{"X (Twitter) Pixel", catAds, []string{"ads-twitter.com", "analytics.twitter.com", "t.co"}, nil},
	{"Microsoft Advertising", catAds, []string{"bat.bing.com"}, nil},
	{"Snap Pixel", catAds, []string{"tr.snapchat.com", "sc-static.net"}, nil},
	{"Pinterest Tag", catAds, []string{"ct.pinterest.com"}, nil},
	{"Reddit Pixel", catAds, []string{"alb.reddit.com", "redditstatic.com"}, nil},
}

// hostIs reports whether host is h or one of its subdomains (h may carry a
// path prefix, as "google.com/pagead").
func hostIs(u *url.URL, h string) bool {
	host := strings.ToLower(u.Hostname())
	name, prefix, _ := strings.Cut(h, "/")
	if host != name && !strings.HasSuffix(host, "."+name) {
		return false
	}
	return prefix == "" || strings.HasPrefix(strings.TrimPrefix(u.Path, "/"), prefix)
}

// identify names the vendor a request goes to: by its host, or by a
// collection endpoint's path on any host (proxied=true: a vendor reached
// through another host, often the site's own).
func identify(u *url.URL) (v vendor, ok, proxied bool) {
	for _, v := range vendors {
		for _, h := range v.hosts {
			if hostIs(u, h) {
				return v, true, false
			}
		}
	}
	if u.Query().Get("ddforward") != "" { // Datadog's browser SDK, through its proxy option
		for _, v := range vendors {
			if v.name == "Datadog" {
				return v, true, true
			}
		}
	}
	for _, v := range vendors {
		if v.path != nil && v.path.MatchString(u.Path) && vendorQuery(v, u) {
			return v, true, true
		}
	}
	return vendor{}, false, false
}

// vendorQuery tells a proxied vendor's request from the site's own on a
// path that could be either: the query or form the vendor's library adds.
func vendorQuery(v vendor, u *url.URL) bool {
	q := u.Query()
	switch v.name {
	case "Google Analytics":
		return q.Get("v") != "" && (q.Get("tid") != "" || q.Get("_p") != "")
	case "Meta Pixel":
		return q.Get("id") != "" && q.Get("ev") != ""
	case "Sentry":
		return q.Get("sentry_key") != "" || q.Get("sentry_version") != ""
	case "Datadog":
		return q.Get("ddsource") != "" || q.Get("dd-api-key") != ""
	}
	return true
}
