// Package phpinfo recognizes PHP's phpinfo() output and extracts what it
// discloses: the PHP version, the system, paths, and security-relevant
// settings, and the names of environment variables that look like secrets.
package phpinfo

import (
	"bytes"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

var (
	titleRe   = regexp.MustCompile(`(?i)<title>[^<]*phpinfo\(\)\s*</title>`)
	versionRe = regexp.MustCompile(`PHP Version ([0-9][0-9A-Za-z.+~-]*)`)
	// nameRe matches file names commonly used for phpinfo pages.
	nameRe = regexp.MustCompile(`(?i)(^|/)(php_?info\w*|info|i|pi|php|test|phptest|test_?php|x|version|infophp|php-?test)\.php$`)
	// secretName marks environment variables whose values are likely secrets.
	secretName = regexp.MustCompile(`(?i)pass(word|wd)?|secret|token|api_?key|private_?key|access_?key|credential|auth|dsn|database_url|conn(ection)?_?str`)
)

// LikelyPath reports whether path is named like a phpinfo page, or mentions
// phpinfo.
func LikelyPath(path string) bool {
	return nameRe.MatchString(path) || strings.Contains(strings.ToLower(path), "phpinfo")
}

// Is reports whether body is phpinfo() output: its title, or the version
// banner together with the structure phpinfo() always prints (its e/v
// tables and the Zend Engine or license section). A page that merely
// mentions "PHP Version 8" is not.
func Is(body []byte) bool {
	if titleRe.Match(body) {
		return true
	}
	return versionRe.Match(body) && bytes.Contains(body, []byte(`class="e"`)) &&
		(bytes.Contains(body, []byte("Zend Engine")) || bytes.Contains(body, []byte("PHP License")))
}

// settings are the rows reported, by their phpinfo() label.
var settings = []struct{ label, key string }{
	{"System", "system"},
	{"Server API", "server_api"},
	{"Loaded Configuration File", "loaded_config"},
	{"Configuration File (php.ini) Path", "config_path"},
	{"DOCUMENT_ROOT", "document_root"},
	{"SERVER_ADDR", "server_addr"},
	{"disable_functions", "disable_functions"},
	{"open_basedir", "open_basedir"},
	{"allow_url_include", "allow_url_include"},
	{"allow_url_fopen", "allow_url_fopen"},
	{"display_errors", "display_errors"},
	{"expose_php", "expose_php"},
}

// Details returns what the page discloses: version, the settings above
// (first value, as phpinfo() shows local and master values), and
// env_secrets, the names of environment and server variables that look like
// secrets (their values are not copied).
func Details(body []byte) map[string]string {
	out := map[string]string{}
	if m := versionRe.FindSubmatch(body); m != nil {
		out["php_version"] = string(m[1])
	}
	rows := rows(body)
	for _, s := range settings {
		for _, r := range rows {
			label := strings.TrimSpace(r[0])
			// $_SERVER['DOCUMENT_ROOT'], _SERVER["DOCUMENT_ROOT"], DOCUMENT_ROOT
			bare := strings.Trim(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(label, "$"), "_SERVER"), "_ENV"), `[]"'`)
			if (label == s.label || bare == s.label) && out[s.key] == "" {
				v := strings.TrimSpace(r[1])
				if v == "" {
					v = "no value"
				}
				out[s.key] = clip(v)
			}
		}
	}
	var secrets []string
	for _, r := range rows {
		label := strings.TrimSpace(r[0])
		name := strings.Trim(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(label, "$"), "_SERVER"), "_ENV"), `[]"'`)
		if name == "" || strings.ContainsAny(name, " ()") || !secretName.MatchString(name) {
			continue
		}
		if v := strings.TrimSpace(r[1]); v != "" && v != "no value" && !slices.Contains(secrets, name) {
			secrets = append(secrets, name)
		}
	}
	if len(secrets) > 0 {
		out["env_secrets"] = strings.Join(secrets, ", ")
	}
	return out
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

// rows returns the label and first value of each <td class="e"> row.
func rows(body []byte) [][2]string {
	var out [][2]string
	z := html.NewTokenizer(bytes.NewReader(body))
	var cell string // "e" or "v" while inside one
	var label, value strings.Builder
	inRow, haveValue := false, false
	for {
		switch z.Next() {
		case html.ErrorToken:
			return out
		case html.StartTagToken:
			name, more := z.TagName()
			switch string(name) {
			case "tr":
				inRow, haveValue = true, false
				label.Reset()
				value.Reset()
			case "td":
				class := ""
				for more {
					var k, v []byte
					k, v, more = z.TagAttr()
					if string(k) == "class" {
						class = string(v)
					}
				}
				cell = class
				if class == "v" && haveValue {
					cell = "" // a second (master) value
				}
			}
		case html.TextToken:
			switch cell {
			case "e":
				label.Write(z.Text())
			case "v":
				value.Write(z.Text())
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			switch string(name) {
			case "td":
				if cell == "v" {
					haveValue = true
				}
				cell = ""
			case "tr":
				if inRow && label.Len() > 0 {
					out = append(out, [2]string{label.String(), value.String()})
				}
				inRow = false
			}
		}
	}
}
