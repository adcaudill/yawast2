package web

import (
	"regexp"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// productDocsTitle is the title of a page of documentation a product ships
// with: Tomcat's (the docs application, "Apache Tomcat 8 (8.5.23) - Manager
// App HOW-TO", deployed by default before Tomcat 9.0.30's images).
var productDocsTitle = regexp.MustCompile(`<title>Apache Tomcat \d+(?: Configuration Reference)? \(\d+\.\d+[^)]*\) - `)

// productDocs reports whether a page is a product's own documentation,
// whose example errors, addresses, and stack traces are the product's
// text, not the site's: reporting them would describe the manual.
func productDocs(ex *httpx.Exchange) bool {
	return ex.Response.StatusCode == 200 && isHTML(ex) && (productDocsTitle.Match(ex.Body) || docsGenerator.Match(ex.Body))
}

// docsGenerator is the generator meta tag of documentation tools (NetBox
// ships its manual, built with MkDocs, at /static/docs/).
var docsGenerator = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["'](?:mkdocs|sphinx|docutils|docusaurus|vitepress)`)
