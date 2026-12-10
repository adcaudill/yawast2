package discovery

import (
	"bytes"
	"testing"
)

// TestEmbeddedSpec: swagger-ui-express (Juice Shop's /api-docs/) puts the
// document in its init script.
func TestEmbeddedSpec(t *testing.T) {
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
