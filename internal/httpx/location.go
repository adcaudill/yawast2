package httpx

import "net/http"

// setAsideLocation holds a redirect's Location that doesn't parse as a URL
// while the response passes through http.Client.
const setAsideLocation = "X-Yawast-Unparsed-Location"

// keepLocation keeps a redirect whose Location doesn't parse as a URL
// ("http://127.0.0.1:9006ywmtqb5z": BookStack appends a form's _return to
// its origin). http.Client fails such a response ("failed to parse
// Location header"), even when it doesn't follow redirects: a check lost
// the answer, at the very sink it was testing, and the client counted a
// failure. The Location is set aside for the client, and put back
// (restoreLocation) before anyone reads it.
type keepLocation struct{ rt http.RoundTripper }

func (k keepLocation) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := k.rt.RoundTrip(req)
	if err != nil || resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return resp, err
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		if _, perr := req.URL.Parse(loc); perr != nil {
			resp.Header.Del("Location")
			resp.Header.Set(setAsideLocation, loc)
		}
	}
	return resp, nil
}

// restoreLocation puts back a Location keepLocation set aside.
func restoreLocation(resp *http.Response) {
	if loc := resp.Header.Get(setAsideLocation); loc != "" {
		resp.Header.Del(setAsideLocation)
		resp.Header.Set("Location", loc)
	}
}
