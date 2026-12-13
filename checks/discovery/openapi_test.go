package discovery

import (
	"bytes"
	"strings"
	"testing"
)

// TestEmbeddedSpec: swagger-ui-express (Juice Shop's /api-docs/) puts the
// document in its init script.
func TestEmbeddedSpec(t *testing.T) {
	t.Parallel()
	js := []byte(`window.onload = function() {
  var options = {
  "swaggerDoc": {
    "openapi": "3.0.0",
    "servers": [{"url": "/b2b/v2"}],
    "info": {"title": "B2B API", "description": "a } in a string, and \" a quote"},
    "paths": {"/orders": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"cid": {"type": "string"}}}}}}}}}
  },
  "customOptions": {}
};`)
	doc := embeddedSpec(js)
	if doc == nil || !bytes.HasSuffix(doc, []byte("}}}}}}}}}\n  }")) {
		t.Fatalf("doc: %s", doc)
	}
	if embeddedSpec([]byte(`var options = {"url": "/openapi.json"}`)) != nil {
		t.Error("no embedded document")
	}
}

// TestSwaggerURL: the document a Swagger UI page names, in its config or
// in its mount element's attribute (Gitea's /api/swagger).
func TestSwaggerURL(t *testing.T) {
	t.Parallel()
	for page, want := range map[string]string{
		`<div id="swagger-ui" data-source="/swagger.v1.json"></div>`:      "/swagger.v1.json",
		`SwaggerUIBundle({ url: "/v3/api-docs", dom_id: '#swagger-ui' })`: "/v3/api-docs",
	} {
		m := swaggerURL.FindSubmatch([]byte(page))
		if m == nil || string(m[1])+string(m[2]) != want {
			t.Errorf("%s: %q", page, m)
		}
	}
}

// TestInlineSpec: Stoplight Elements (Kimai's /api/doc) assigns the document
// in a script; a page that only mentions "openapi" has none.
func TestInlineSpec(t *testing.T) {
	t.Parallel()
	page := []byte(`<html><body><elements-api id="docs"/><script defer>
const docs = document.getElementById('docs');
docs.apiDescriptionDocument = {"spec":{"openapi":"3.0.0","info":{"title":"Kimai - API","version":"1"},"paths":{"/api/invoices/{id}":{"get":{"responses":{"200":{"description":"ok"}}}}}}};
</script></body></html>`)
	doc := inlineSpec(page)
	if doc == nil || !strings.HasPrefix(string(doc), `{"openapi":"3.0.0"`) || !strings.HasSuffix(string(doc), `"ok"}}}}}}`) {
		t.Fatalf("inline spec: %s", doc)
	}
	if d := inlineSpec([]byte(`<p>We describe our API with "openapi": see the docs.</p>`)); d != nil {
		t.Errorf("a mention taken for a document: %s", d)
	}
}
