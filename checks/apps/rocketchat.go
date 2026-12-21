package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(RocketChat{}) }

const ruleRocketChatPolicy = "app.rocketchat.cve-2021-22911"

// RocketChat checks Rocket.Chat for CVE-2021-22911 (3.12.1 through
// 3.13.2): getPasswordPolicy, callable without signing in, looks a user up
// by the password reset token it's given without checking that it's a
// string, so a MongoDB operator ({"$regex": ...}) goes into the query, and
// the answers tell its matches apart: anyone reads a pending reset token
// a character at a time and takes the account (an administrator's
// included).
//
// On Rocket.Chat (/api/info), it calls getPasswordPolicy through
// method.callAnon twice: the token a random string (the control: "Invalid
// user"), then {"$regex": "^yw<random>"}, which matches no token. The same
// answer for the operator, where a fixed release refuses anything but a
// string ("Match error: Expected string, got object"), means it reached
// the query. No token is read.
type RocketChat struct{}

func (RocketChat) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.rocketchat",
		Name: "Rocket.Chat getPasswordPolicy NoSQL injection (CVE-2021-22911)",
		Description: "On Rocket.Chat, calls getPasswordPolicy without signing in with a MongoDB $regex where the reset token " +
			"goes: taken like a string (no type error) means anyone reads reset tokens and takes accounts. No token is read.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "rocketchat", "node", "nosqli", "auth"},
		Rules:         []string{ruleRocketChatPolicy},
	}
}

// rocketChatCall calls getPasswordPolicy with token through
// method.callAnon and returns the exchange and the method's error code.
func rocketChatCall(ctx context.Context, env *engine.Env, endpoint string, token any) (*httpx.Exchange, string, string) {
	msg, _ := json.Marshal(map[string]any{"msg": "method", "method": "getPasswordPolicy", "params": []any{map[string]any{"token": token}}, "id": "1"})
	body, _ := json.Marshal(map[string]string{"message": string(msg)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, "", ""
	}
	req.Header.Set("Content-Type", "application/json")
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil, "", ""
	}
	var outer struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(ex.Body, &outer) != nil {
		return ex, "", ""
	}
	var inner struct {
		Error struct {
			Error   any    `json:"error"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(outer.Message), &inner) != nil {
		return ex, "", ""
	}
	code, _ := inner.Error.Error.(string)
	return ex, code, inner.Error.Message
}

func (RocketChat) Run(ctx context.Context, env *engine.Env) error {
	info, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/api/info"}).String())
	if err != nil || info.Response.StatusCode != http.StatusOK {
		return nil
	}
	var i struct {
		Version string `json:"version"`
		Success bool   `json:"success"`
	}
	if json.Unmarshal(info.Body, &i) != nil || !i.Success || i.Version == "" {
		return nil
	}
	endpoint := env.Target.ResolveReference(&url.URL{Path: "/api/v1/method.callAnon/getPasswordPolicy"}).String()
	random := "yw" + strings.ToLower(inject.Letters(12))
	ctl, ctlCode, _ := rocketChatCall(ctx, env, endpoint, random)
	if ctl == nil || ctlCode != "error-invalid-user" {
		return nil // no such method, or not answering as expected
	}
	op := map[string]string{"$regex": "^" + random}
	ex, code, message := rocketChatCall(ctx, env, endpoint, op)
	if ex == nil || code != ctlCode || strings.Contains(message, "Match error") {
		return nil
	}
	payload, _ := json.Marshal(map[string]any{"token": op})
	ev := ex.Evidence()
	ev.Payload = string(payload)
	ev.Highlight = "error-invalid-user"
	ev.Related = append(ev.Related, ctl.Exchange("The control: the token a string"))
	ev.Data = map[string]string{"version": i.Version, "shown": "getPasswordPolicy, without signing in, took a MongoDB $regex " +
		"as the reset token and answered it as it answers a string (\"Invalid user\"), where a fixed release refuses anything " +
		"but a string: the operator reached the query, which is how reset tokens are read"}
	env.Emit(finding.Finding{RuleID: ruleRocketChatPolicy, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: endpoint, Method: http.MethodPost, Parameter: "params[0].token", ParameterIn: "body"},
		Evidence: ev})
	return nil
}
