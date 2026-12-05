// Package reportschema generates the JSON Schema of yawast's JSON report
// (finding.Report), published at https://yawast.com/schema/report.json.
package reportschema

import (
	"encoding/json"
	"reflect"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/adcaudill/yawast2/pkg/finding"
)

// URL is where the schema is published.
const URL = "https://yawast.com/schema/report.json"

func enum(values ...string) *jsonschema.Schema {
	e := make([]any, len(values))
	for i, v := range values {
		e[i] = v
	}
	return &jsonschema.Schema{Type: "string", Enum: e}
}

// Schema returns the report's schema.
func Schema() (*jsonschema.Schema, error) {
	s, err := jsonschema.For[finding.Report](&jsonschema.ForOptions{TypeSchemas: map[reflect.Type]*jsonschema.Schema{
		reflect.TypeFor[finding.Severity]():    enum("info", "low", "medium", "high", "critical"),
		reflect.TypeFor[finding.Confidence]():  enum("tentative", "firm", "certain"),
		reflect.TypeFor[finding.CheckStatus](): enum(string(finding.CheckOK), string(finding.CheckError), string(finding.CheckSkipped)),
	}})
	if err != nil {
		return nil, err
	}
	// Schema versions only add fields, so a newer report must still
	// validate against an older schema: allow unknown properties.
	allowAdditions(s)
	s.Schema = "https://json-schema.org/draft/2020-12/schema"
	s.ID = URL
	s.Title = "yawast report"
	s.Description = "The JSON report of a yawast scan (yawast scan --format json), schema version " + finding.SchemaVersion +
		". Versions only add fields; see https://yawast.com/output/."
	return s, nil
}

// JSON returns the schema, indented, with a final newline.
func JSON() ([]byte, error) {
	s, err := Schema()
	if err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// allowAdditions removes "additionalProperties": false throughout s.
func allowAdditions(s *jsonschema.Schema) {
	if s == nil {
		return
	}
	if a := s.AdditionalProperties; a != nil && a.Not != nil && reflect.ValueOf(*a.Not).IsZero() {
		s.AdditionalProperties = nil
	} else {
		allowAdditions(s.AdditionalProperties)
	}
	for _, p := range s.Properties {
		allowAdditions(p)
	}
	allowAdditions(s.Items)
	for _, d := range s.Defs {
		allowAdditions(d)
	}
}
