package code

import "testing"

// TestSandboxErrors: a JavaScript sandbox's parser errors, as Juice Shop's
// B2B orders (notevil, esprima) show them, are evaluation errors; a page
// that merely mentions esprima isn't.
func TestSandboxErrors(t *testing.T) {
	var node *language
	for i := range languages {
		if languages[i].name == "node" {
			node = &languages[i]
		}
	}
	for body, want := range map[string]bool{
		`/juice-shop/node_modules/notevil/node_modules/esprima/esprima.js:3872 throw e; ^ Error: Line 1: Unexpected token ILLEGAL at throwError (/juice-shop/node_modules/notevil/node_modules/esprima/esprima.js:1161:21)`: true,
		`SyntaxError: Unterminated string constant (1:0) at Parser.pp$4.raise (/app/node_modules/acorn/dist/acorn.js:2927:15)`:                                                                                              true,
		`<p>We parse your config with esprima.</p> Error: Line 1: Unexpected token`:                                                                                                                                         false,
	} {
		if got := node.errors.MatchString(body); got != want {
			t.Errorf("%v, want %v: %s", got, want, body)
		}
	}
}
