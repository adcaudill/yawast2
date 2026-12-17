package mcpx

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// event is one server-sent event.
type event struct{ name, data string }

// parseEvents splits a body of server-sent events.
func parseEvents(body string) []event {
	var out []event
	var cur event
	var data []string
	flush := func() {
		if len(data) > 0 || cur.name != "" {
			cur.data = strings.Join(data, "\n")
			out = append(out, cur)
		}
		cur, data = event{}, nil
	}
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "event:"):
			cur.name = strings.TrimSpace(line[len("event:"):])
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(line[len("data:"):], " "))
		}
	}
	flush()
	return out
}

// openSSE opens the HTTP+SSE transport's event stream at c.Endpoint, waits
// for the endpoint event naming the message URL, and initializes over it.
func (c *Client) openSSE(ctx context.Context) error {
	stream := c.StreamURL
	if stream == nil {
		stream = c.Endpoint
	}
	req, err := http.NewRequestWithContext(c.ctx(context.WithoutCancel(ctx)), http.MethodGet, stream.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	for k, vs := range c.Header {
		req.Header[k] = append([]string(nil), vs...)
	}
	ex, err := c.http.Stream(req)
	if err != nil {
		return err
	}
	body := ex.Response.Body
	switch ex.Response.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		b, _ := io.ReadAll(io.LimitReader(body, 64<<10))
		_ = body.Close()
		ex.Body = b
		return &AuthError{Exchange: ex}
	}
	if ex.Response.StatusCode != http.StatusOK || !strings.Contains(ex.Response.Header.Get("Content-Type"), "text/event-stream") {
		_ = body.Close()
		return ErrNotMCP
	}
	conn := &sseConn{waiting: map[string]chan message{}, body: body, done: make(chan struct{})}
	endpoint := make(chan string, 1)
	go func() {
		defer conn.close()
		r := bufio.NewReaderSize(body, 64<<10)
		var cur event
		var data []string
		for {
			line, err := r.ReadString('\n')
			line = strings.TrimRight(line, "\r\n")
			switch {
			case err != nil:
				return
			case line == "":
				cur.data = strings.Join(data, "\n")
				if cur.name == "endpoint" {
					select {
					case endpoint <- strings.TrimSpace(cur.data):
					default:
					}
				} else if cur.data != "" {
					var m message
					if json.Unmarshal([]byte(cur.data), &m) == nil && m.Method == "" {
						conn.deliver(m)
					}
				}
				cur, data = event{}, nil
			case strings.HasPrefix(line, "event:"):
				cur.name = strings.TrimSpace(line[len("event:"):])
			case strings.HasPrefix(line, "data:"):
				data = append(data, strings.TrimPrefix(line[len("data:"):], " "))
			}
		}
	}()
	var target string
	select {
	case target = <-endpoint:
	case <-time.After(10 * time.Second):
		conn.close()
		return ErrNotMCP
	case <-ctx.Done():
		conn.close()
		return ctx.Err()
	}
	msgURL, err := stream.Parse(target)
	if err != nil || !strings.EqualFold(msgURL.Host, stream.Host) {
		conn.close()
		return errors.Join(ErrNotMCP, err)
	}
	c.StreamURL, c.Endpoint, c.sse = stream, msgURL, conn
	c.Transport = SSE
	if err := c.initialize(ctx); err != nil {
		conn.close()
		return err
	}
	return nil
}
