package browser

import (
	"context"
	"encoding/json"
	"time"
)

// Cookie banners: a site that asks before it tracks loads its analytics,
// session replay, and ad pixels only once the visitor accepts, so what
// they send can't be seen until then.

// Consent is what became of a page's cookie banner.
type Consent struct {
	// Shown is whether the page had a banner asking for consent.
	Shown bool
	// Accepted is whether it was accepted: its button pressed, and gone.
	Accepted bool
	// Tool is the consent tool, when known by its markup ("OneTrust").
	Tool string
	// Button is the label of the button pressed.
	Button string
}

// consentJS finds the page's cookie banner, and presses the button that
// accepts everything it asks for. It returns the state: "none" (no banner),
// "pending" (a consent tool is loading: its banner may come), "clicked", or
// "stuck" (a banner with no button to press, or one in another site's
// frame, which the page's scripts can't reach).
//
// First the known tools, by their own accept buttons. Then any dialog, or
// box fixed over the page, that talks about cookies: its button that says
// it accepts, in the languages below, the one that accepts all before the
// others. A button that refuses, narrows the choice, or opens settings is
// never pressed; nor is a link to another page; nor anything in a box with
// fields to fill in (a sign-up form that mentions the cookie policy, a
// consent form for a treatment).
const consentJS = `(() => {
  const vis = e => { const r = e.getBoundingClientRect(), s = getComputedStyle(e);
    return r.width > 1 && r.height > 1 && s.visibility !== 'hidden' && s.display !== 'none' && Number(s.opacity) > 0.05; };
  const label = e => (e.innerText || e.value || e.getAttribute('aria-label') || e.title || '').replace(/\s+/g, ' ').trim();
  // The document, and the open shadow roots in it.
  const roots = [document];
  for (let i = 0; i < roots.length && roots.length < 60; i++)
    for (const e of roots[i].querySelectorAll('*')) if (e.shadowRoot) roots.push(e.shadowRoot);
  const all = sel => roots.flatMap(r => { try { return Array.from(r.querySelectorAll(sel)); } catch (e) { return []; } });
  const press = (e, tool) => { window.__yawastConsent = e; const l = label(e).slice(0, 80); e.click(); return JSON.stringify({state: 'clicked', tool: tool, button: l}); };

  const tools = [
    ['OneTrust', '#onetrust-accept-btn-handler, #accept-recommended-btn-handler'],
    ['Cookiebot', '#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll, #CybotCookiebotDialogBodyButtonAccept'],
    ['Didomi', '#didomi-notice-agree-button'],
    ['Usercentrics', '[data-testid="uc-accept-all-button"], #usercentrics-cmp-ui #accept, #accept.uc-accept-button'],
    ['TrustArc', '#truste-consent-button'],
    ['InMobi Choice', '.qc-cmp2-summary-buttons button[mode="primary"]'],
    ['Google consent messages', '.fc-cta-consent'],
    ['CookieYes', '.cky-btn-accept, #cookie_action_close_header, #wt-cli-accept-all-btn'],
    ['Complianz', '.cmplz-btn.cmplz-accept'],
    ['Osano', '.osano-cm-accept-all'],
    ['Termly', '[data-tid="banner-accept"]'],
    ['iubenda', '.iubenda-cs-accept-btn'],
    ['CookieScript', '#cookiescript_accept'],
    ['Axeptio', '#axeptio_btn_acceptAll'],
    ['tarteaucitron', '#tarteaucitronPersonalize2'],
    ['Civic Cookie Control', '#ccc-recommended-settings, #ccc-notify-accept'],
    ['Klaro', '.klaro .cm-btn-accept-all, .klaro .cm-btn-success'],
    ['CookieConsent', '#cc-main [data-role="all"], #c-p-bn, .cc-window .cc-allow, .cc-window .cc-dismiss'],
    ['Borlabs Cookie', '[data-cookie-accept-all], .brlbs-btn-accept-all'],
    ['Shopify', '#shopify-pc__banner__btn-accept'],
    ['HubSpot', '#hs-eu-confirmation-button'],
    ['Drupal EU Cookie Compliance', '.eu-cookie-compliance-banner .agree-button'],
  ];
  for (const [tool, sel] of tools) for (const e of all(sel)) if (vis(e)) return press(e, tool);

  const cookies = /cookie|evästee|ciasteczk|tracking technolog|similar technolog|trackers/i;
  const named = /cookie|consent|gdpr|\bcmp\b|privacy-?(banner|notice|popup|prompt)/i;
  const yes = /\b(accept|allow|agree)|^(yes, )?(i )?consent\b|akzeptier|zustimm|einverstanden|annehm|erlaub|autoris|d'accord|acept|permitir|accett|acconsent|akkoord|toestaan|aceit|concord|godkänn|tillåt|godkend|tillad|godta|aksepter|tillat|hyväksy|salli|akcept|zgadzam|zezw/i;
  const everything = /\ball\b|\balle[ns]?\b|\btou(t|s|tes)\b|\btod[ao]s?\b|\btutt[ie]\b|\balla\b|\btudo\b|\bkaikki\b|wszystk/i;
  const fine = /^(ok|okay|got it|understood|i understand|verstanden|entendido|compris|ho capito|begrepen|entendi|jag förstår|forstått|selvä|rozumiem)[!. ]*$/i;
  const no = new RegExp([
    'reject|declin|\\bden(y|ied)|refus|\\bonly\\b|necessar|essential|\\brequired|select|setting|preferenc|manag|custom|\\boptions?\\b|choose|\\bmore\\b|learn|polic|detail|without|don.?t|\\bnot\\b|disagree|unsubscri',
    'ablehn|verweiger|\\bnur\\b|notwendig|erforderlich|essenziell|auswahl|ausgewähl|einstell|anpass|\\bmehr\\b|\\bohne\\b|nicht',
    'rejeter|\\bsans\\b|nécessaire|paramét|personnalis|\\bgérer|savoir plus', 'rechaz|selecci|\\bsolo\\b|\\bsólo\\b|configur|personaliz|ajust|\\bsin\\b|\\bno\\b',
    'rifiut|\\bsenza\\b|\\bnon\\b', 'weiger|noodzakelijk|alleen|instell|\\bniet\\b|voorkeur', 'rejeit|recus|somente|apenas|\\bsem\\b|\\bnão\\b',
    'avvis|avböj|endast|nödvänd|inställ|\\binte\\b', 'afvis|\\bkun\\b|nødvend|indstil|innstil|\\bikke\\b', 'hylkää|\\bvain\\b|välttämät|asetuk', 'odrzu|tylko|niezb|ustawie|\\bnie\\b',
  ].join('|'), 'i');

  let banner = false, best = null, top = 0;
  const seen = new Set();
  for (const root of roots) {
    for (const box of root.querySelectorAll('div, section, aside, dialog, form, footer, [role]')) {
      const id = (box.id || '') + ' ' + (box.getAttribute('class') || '') + ' ' + (box.getAttribute('aria-label') || '');
      const own = named.test(id);
      const dialog = box.matches('dialog[open], [role=dialog], [role=alertdialog], [aria-modal=true]');
      const over = dialog || /fixed|sticky/.test(getComputedStyle(box).position);
      if (!own && !over) continue;
      if (!vis(box) && !Array.from(box.children).some(vis)) continue;
      const text = (box.innerText || '').slice(0, 8000);
      if (!cookies.test(text) && !(root !== document && cookies.test(root.textContent || ''))) continue;
      if (Array.from(box.querySelectorAll('input, textarea, select')).some(f => vis(f) && !/^(checkbox|radio|button|submit|hidden|range)$/.test(f.type))) continue;
      const buttons = Array.from(box.querySelectorAll('button, [role=button], input[type=button], input[type=submit], a')).filter(vis);
      if (buttons.length === 0 || buttons.length > 40) continue;
      if (over && (own || dialog)) banner = true; // not a page that sells cookie tools
      for (const b of buttons) {
        if (seen.has(b)) continue;
        if (b.tagName === 'A' && b.getAttribute('role') !== 'button' && !/^(#.*|javascript:.*)?$/i.test(b.getAttribute('href') || '')) continue;
        const l = label(b);
        if (!l || l.length > 60 || no.test(l)) continue;
        const n = yes.test(l) ? (everything.test(l) ? 3 : 2) : fine.test(l) && own ? 1 : 0;
        if (n === 0) continue;
        seen.add(b);
        if (n > top) { top = n; best = b; }
      }
    }
  }
  if (best) return press(best, '');

  // A banner in another site's frame.
  for (const f of all('iframe')) {
    if (vis(f) && /privacy-mgmt|sp_message|sourcepoint|trustarc|consensu|consent|cookie-?(banner|notice)/i.test((f.src || '') + ' ' + f.id + ' ' + f.title))
      return JSON.stringify({state: 'stuck', tool: /privacy-mgmt|sp_message|sourcepoint/i.test(f.src + f.id) ? 'Sourcepoint' : /trustarc/i.test(f.src) ? 'TrustArc' : ''});
  }
  if (banner) return JSON.stringify({state: 'stuck', tool: ''});
  const loading = Array.from(document.scripts).some(s => /cookielaw|onetrust|cookiebot|didomi|usercentrics|trustarc|consensu|privacy-mgmt|cookieyes|osano|termly|iubenda|cookie-?script|axept|consent|cookie-?law|complianz|klaro/i.test(s.src));
  return JSON.stringify({state: loading ? 'pending' : 'none'});
})()`

// consentGoneJS is whether the button consentJS pressed is gone (with the
// page, or from it).
const consentGoneJS = `(() => { const e = window.__yawastConsent; if (!e || !e.isConnected) return true;
  const r = e.getBoundingClientRect(), s = getComputedStyle(e);
  return r.width < 1 || r.height < 1 || r.top >= innerHeight || r.bottom <= 0 || s.visibility === 'hidden' || Number(s.opacity) < 0.05; })()`

// Waits for a banner: scripts draw most of them after the page has loaded,
// a consent tool from its own host later still.
var (
	bannerWait     = time.Second
	bannerToolWait = 4 * time.Second
	bannerGone     = 3 * time.Second
	bannerPoll     = 200 * time.Millisecond
)

// AcceptCookies accepts the page's cookie banner, if it shows one, as a
// visitor who presses "Accept all" does. With wait, it gives a banner time
// to appear (a second; longer where a known consent tool is loading);
// without, it looks once. The page's scripts then load what they held back:
// the caller waits for that.
func (t *Tab) AcceptCookies(ctx context.Context, wait bool) Consent {
	var st struct{ State, Tool, Button string }
	start := time.Now()
	for {
		raw, err := Evaluate[string](t, consentJS)
		if err != nil || json.Unmarshal([]byte(raw), &st) != nil {
			return Consent{}
		}
		if st.State == "clicked" {
			break
		}
		limit := bannerWait
		if st.State == "pending" || st.State == "stuck" { // coming, or half drawn
			limit = bannerToolWait
		}
		if !wait || ctx.Err() != nil || time.Since(start) >= limit {
			return Consent{Shown: st.State == "stuck", Tool: st.Tool}
		}
		pause(ctx, bannerPoll)
	}
	c := Consent{Shown: true, Tool: st.Tool, Button: st.Button}
	for end := time.Now().Add(bannerGone); !c.Accepted && time.Now().Before(end) && ctx.Err() == nil; {
		pause(ctx, bannerPoll)
		// No answer is a page that went away (a form sent, a reload).
		gone, err := Evaluate[bool](t, consentGoneJS)
		c.Accepted = gone || err != nil
	}
	return c
}

func pause(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
