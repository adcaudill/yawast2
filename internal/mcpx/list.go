package mcpx

import (
	"context"
	"encoding/json"
	"errors"
)

// Annotations are a tool's hints about what calling it does. The
// specification says clients mustn't trust them from an untrusted server:
// they only narrow what yawast calls (Classify), never widen it.
type Annotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// Tool is a tool the server offers.
type Tool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	InputSchema map[string]any  `json:"inputSchema,omitempty"`
	Annotations *Annotations    `json:"annotations,omitempty"`
	Raw         json.RawMessage `json:"-"`
}

// PromptArg is one of a prompt's arguments.
type PromptArg struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// Prompt is a prompt template the server offers.
type Prompt struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	Arguments   []PromptArg     `json:"arguments,omitempty"`
	Raw         json.RawMessage `json:"-"`
}

// Resource is a resource the server offers (a fixed URI).
type Resource struct {
	URI         string          `json:"uri"`
	Name        string          `json:"name,omitempty"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	MimeType    string          `json:"mimeType,omitempty"`
	Raw         json.RawMessage `json:"-"`
}

// Template is a resource template (a URI with variables).
type Template struct {
	URITemplate string          `json:"uriTemplate"`
	Name        string          `json:"name,omitempty"`
	Description string          `json:"description,omitempty"`
	MimeType    string          `json:"mimeType,omitempty"`
	Raw         json.RawMessage `json:"-"`
}

// Limits on listing: pages followed, and items kept.
const (
	maxPages = 20
	maxItems = 500
)

// list follows a list method's pages, decoding each page's items (under
// key) into raw messages.
func (c *Client) list(ctx context.Context, method, key string) ([]json.RawMessage, *Reply, error) {
	var out []json.RawMessage
	var first *Reply
	cursor := ""
	for page := 0; page < maxPages && len(out) < maxItems; page++ {
		var params map[string]any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		r, err := c.Call(ctx, method, params)
		if first == nil {
			first = r
		}
		if err != nil {
			return out, first, err
		}
		if r.Error != nil {
			return out, first, r.Error
		}
		var res map[string]json.RawMessage
		if json.Unmarshal(r.Result, &res) != nil {
			return out, first, ErrNotMCP
		}
		var items []json.RawMessage
		_ = json.Unmarshal(res[key], &items)
		out = append(out, items...)
		var next string
		if json.Unmarshal(res["nextCursor"], &next) != nil || next == "" || next == cursor {
			break
		}
		cursor = next
	}
	if len(out) > maxItems {
		out = out[:maxItems]
	}
	return out, first, nil
}

// Tools lists the server's tools, and returns the first page's reply.
func (c *Client) Tools(ctx context.Context) ([]Tool, *Reply, error) {
	raws, r, err := c.list(ctx, "tools/list", "tools")
	var out []Tool
	for _, raw := range raws {
		var t Tool
		if json.Unmarshal(raw, &t) == nil && t.Name != "" {
			t.Raw = raw
			out = append(out, t)
		}
	}
	return out, r, err
}

// Prompts lists the server's prompts.
func (c *Client) Prompts(ctx context.Context) ([]Prompt, error) {
	raws, _, err := c.list(ctx, "prompts/list", "prompts")
	var out []Prompt
	for _, raw := range raws {
		var p Prompt
		if json.Unmarshal(raw, &p) == nil && p.Name != "" {
			p.Raw = raw
			out = append(out, p)
		}
	}
	return out, err
}

// Resources lists the server's resources.
func (c *Client) Resources(ctx context.Context) ([]Resource, error) {
	raws, _, err := c.list(ctx, "resources/list", "resources")
	var out []Resource
	for _, raw := range raws {
		var r Resource
		if json.Unmarshal(raw, &r) == nil && r.URI != "" {
			r.Raw = raw
			out = append(out, r)
		}
	}
	return out, err
}

// Templates lists the server's resource templates.
func (c *Client) Templates(ctx context.Context) ([]Template, error) {
	raws, _, err := c.list(ctx, "resources/templates/list", "resourceTemplates")
	var out []Template
	for _, raw := range raws {
		var t Template
		if json.Unmarshal(raw, &t) == nil && t.URITemplate != "" {
			t.Raw = raw
			out = append(out, t)
		}
	}
	return out, err
}

// CallTool calls a tool and returns its result's text: each text content
// item, joined, and structuredContent's JSON.
func (c *Client) CallTool(ctx context.Context, name string, args map[string]any) (string, *Reply, error) {
	r, err := c.Call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return "", r, err
	}
	if r.Error != nil {
		return "", r, r.Error
	}
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Structured json.RawMessage `json:"structuredContent"`
		IsError    bool            `json:"isError"`
	}
	if json.Unmarshal(r.Result, &res) != nil {
		return "", r, ErrNotMCP
	}
	text := ""
	for _, ct := range res.Content {
		if ct.Type == "text" {
			text += ct.Text + "\n"
		}
	}
	if len(res.Structured) > 0 {
		text += string(res.Structured)
	}
	if res.IsError {
		return text, r, errors.New("mcpx: the tool answered with an error")
	}
	return text, r, nil
}

// ReadResource reads a resource's text.
func (c *Client) ReadResource(ctx context.Context, uri string) (string, *Reply, error) {
	r, err := c.Call(ctx, "resources/read", map[string]any{"uri": uri})
	if err != nil {
		return "", r, err
	}
	if r.Error != nil {
		return "", r, r.Error
	}
	var res struct {
		Contents []struct {
			Text string `json:"text"`
		} `json:"contents"`
	}
	_ = json.Unmarshal(r.Result, &res)
	text := ""
	for _, ct := range res.Contents {
		text += ct.Text + "\n"
	}
	return text, r, nil
}

// GetPrompt renders a prompt and returns its messages' text.
func (c *Client) GetPrompt(ctx context.Context, name string, args map[string]string) (string, *Reply, error) {
	r, err := c.Call(ctx, "prompts/get", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return "", r, err
	}
	if r.Error != nil {
		return "", r, r.Error
	}
	var res struct {
		Description string `json:"description"`
		Messages    []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	_ = json.Unmarshal(r.Result, &res)
	text := res.Description + "\n"
	for _, m := range res.Messages {
		var ct struct {
			Text string `json:"text"`
		}
		if json.Unmarshal(m.Content, &ct) == nil {
			text += ct.Text + "\n"
		}
	}
	return text, r, nil
}
