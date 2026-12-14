package inject

import "regexp"

// MetadataService is a cloud's instance metadata index, reachable without
// a header (the clouds that need one, Google's and Azure's, can't be
// reached by a URL alone), and the entries only its index lists. Only the
// index is read: never credentials or user data.
type MetadataService struct {
	Provider, URL string
	Has           []*regexp.Regexp
}

// Shows reports whether body holds every entry of the service's index.
func (m MetadataService) Shows(body string) bool {
	for _, re := range m.Has {
		if !re.MatchString(body) {
			return false
		}
	}
	return true
}

// MetadataServices are the metadata indexes a server-side fetch can reach.
// Each must show two entries only its index lists, as words (an app may
// wrap the listing in markup). AWS's is first.
var MetadataServices = []MetadataService{
	{"AWS (IMDSv1)", "http://169.254.169.254/latest/meta-data/",
		[]*regexp.Regexp{regexp.MustCompile(`\bami-launch-index\b`), regexp.MustCompile(`\binstance-id\b`)}},
	{"Alibaba Cloud", "http://100.100.100.200/latest/meta-data/",
		[]*regexp.Regexp{regexp.MustCompile(`\bimage-id\b`), regexp.MustCompile(`\bserial-number\b`)}},
	{"DigitalOcean", "http://169.254.169.254/metadata/v1/",
		[]*regexp.Regexp{regexp.MustCompile(`\bvendor-data\b`), regexp.MustCompile(`\bfloating_ip/`)}},
	{"OpenStack", "http://169.254.169.254/openstack/latest/meta_data.json",
		[]*regexp.Regexp{regexp.MustCompile(`"uuid"\s*:`), regexp.MustCompile(`"availability_zone"\s*:`)}},
	{"Oracle Cloud", "http://169.254.169.254/opc/v1/instance/",
		[]*regexp.Regexp{regexp.MustCompile(`"compartmentId"\s*:`), regexp.MustCompile(`"availabilityDomain"\s*:`)}},
}

// Outside is a page outside any target whose text is known and unchanging.
type Outside struct {
	Host, URL string
	Has       *regexp.Regexp
}

// OutsidePage is IANA's example domain. Its text in a response, absent
// from the target's own, shows the server fetched it.
var OutsidePage = Outside{"example.com", "http://example.com/", regexp.MustCompile(`Example Domain`)}

// OutsidePages are outside pages on unrelated hosting: example.com behind
// Cloudflare, and CERN's first website on CERN's own servers. A front end
// shared with one of them (a CDN that serves many sites, routing each by
// its host) can serve its page without fetching anything; only a server
// that fetches serves both.
var OutsidePages = []Outside{
	OutsidePage,
	{"info.cern.ch", "http://info.cern.ch/", regexp.MustCompile(`home of the first website`)},
}
