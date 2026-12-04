// Package rules loads the embedded rule catalog. Each rule describes a class
// of finding (name, default severity, description, remediation, references)
// and is referenced by checks via its stable ID.
package rules

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"sort"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/adcaudill/yawast2/pkg/finding"
)

//go:embed catalog/*.yaml
var catalogFS embed.FS

// idPattern enforces lowercase dotted IDs: at least three segments.
var idPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*(\.[a-z0-9]+(-[a-z0-9]+)*){2,}$`)

// Catalog is an immutable, indexed set of rules.
type Catalog struct {
	byID map[string]finding.Rule
}

var (
	defaultOnce    sync.Once
	defaultCatalog *Catalog
	defaultErr     error
)

// Default returns the catalog embedded in the binary.
func Default() (*Catalog, error) {
	defaultOnce.Do(func() {
		defaultCatalog, defaultErr = Load(catalogFS)
	})
	return defaultCatalog, defaultErr
}

// Load parses every *.yaml file under catalog/ in fsys.
func Load(fsys fs.FS) (*Catalog, error) {
	paths, err := fs.Glob(fsys, "catalog/*.yaml")
	if err != nil {
		return nil, err
	}
	c := &Catalog{byID: map[string]finding.Rule{}}
	for _, p := range paths {
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, err
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		var doc struct {
			Rules []finding.Rule `yaml:"rules"`
		}
		if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		for _, r := range doc.Rules {
			if err := validate(r); err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			if _, dup := c.byID[r.ID]; dup {
				return nil, fmt.Errorf("%s: duplicate rule id %q", p, r.ID)
			}
			c.byID[r.ID] = r
		}
	}
	return c, nil
}

func validate(r finding.Rule) error {
	if !idPattern.MatchString(r.ID) {
		return fmt.Errorf("invalid rule id %q", r.ID)
	}
	if r.Name == "" || r.Description == "" {
		return fmt.Errorf("rule %q: name and description are required", r.ID)
	}
	return nil
}

// Get returns the rule with the given ID.
func (c *Catalog) Get(id string) (finding.Rule, bool) {
	r, ok := c.byID[id]
	return r, ok
}

// All returns every rule, sorted by ID.
func (c *Catalog) All() []finding.Rule {
	out := make([]finding.Rule, 0, len(c.byID))
	for _, r := range c.byID {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
