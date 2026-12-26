package formintent

import (
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/htmlx"
)

// TestClassify: forms of the apps the register lab scanned.
func TestClassify(t *testing.T) {
	t.Parallel()
	page, _ := url.Parse("http://lab.test/")
	for _, tt := range []struct {
		name, html string
		want       Intent
	}{
		{"a sign-in", `<form method="post" action="/login"><input name="username"><input type="password" name="password"></form>`, SignIn},
		{"a sign-in remembering the name", `<form method="post" action="/login"><input name="username" value="ann"><input type="password" name="password"></form>`, SignIn},
		{"a sign-up", `<form method="post" action="/register"><input name="email"><input type="password" name="password"><input type="password" name="password2"></form>`, SignUp},
		{"a reset request", `<form method="post" action="/account/lost_password"><input name="mail"></form>`, Reset},
		{"a search", `<form method="get" action="/search"><input name="q"></form>`, Search},
		{"a search posted", `<form method="post" action="/labels/search"><input name="q"></form>`, Search},
		{"OpenProject's settings, PATCH", `<form method="post" action="/my/settings"><input type="hidden" name="_method" value="patch">` +
			`<select name="user[language]"><option value="en" selected>English</option></select></form>`, Edit},
		{"an edit page with nothing filled in", `<form method="post" action="/en/invoice/edit/1"><input type="date" name="paymentDate"><textarea name="comment"></textarea></form>`, Edit},
		{"a profile filled in", `<form method="post" action="/profile"><input name="name" value="Ann"></form>`, Edit},
		{"Redmine's news, to its list", `<form method="post" action="/projects/handbook/news"><input name="news[title]"><textarea name="news[description]"></textarea></form>`, Create},
		{"WordPress's comment", `<form method="post" action="/wp-comments-post.php"><textarea name="comment"></textarea><input name="author"><input name="email"></form>`, Create},
		{"Django admin's add user", `<form method="post" action="/admin/auth/user/add/"><input name="username"><input type="password" name="password1"><input type="password" name="password2"></form>`, Create},
		{"NetBox's preferences", `<form method="post" action="/user/preferences/"><select name="locale.language"><option value="da">Dansk</option></select></form>`, Edit},
		{"nopCommerce's customer info", `<form method="post" action="/customer/info"><input name="FirstName" value="Ann"><input name="Company"></form>`, Edit},
		{"a password change", `<form method="post" action="/my/password"><input type="password" name="password"><input type="password" name="new_password"><input type="password" name="new_password_confirmation"></form>`, Other},
	} {
		_, forms := htmlx.Parse(page, []byte(tt.html))
		if got := Classify(nil, forms[0]); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

// TestEditsRecord: forms whose address says neither what they do nor to
// what (Dolibarr 7, OpenEMR 5).
func TestEditsRecord(t *testing.T) {
	t.Parallel()
	page, _ := url.Parse("http://lab.test/")
	for _, tt := range []struct {
		name, html string
		want       bool
	}{
		{"an empty note", `<form method="post" action="/projet/note.php"><input type="hidden" name="action" value="setnote_private">
			<input type="hidden" name="id" value="1"><textarea name="note_private"></textarea></form>`, true},
		{"a record in the address", `<form method="post" action="/societe/card.php?id=4"><input type="hidden" name="action" value="update"><input name="town"></form>`, true},
		{"a facility", `<form method="post" action="/usergroup/facilities.php"><input type="hidden" name="mode" value="facility">
			<input type="hidden" name="fid" value="3"><input name="facility" value="Clinic"><input name="attn"></form>`, true},
		{"an address (nopCommerce)", `<form method="post" action="/customer/addressedit/1"><input type="hidden" name="Address.Id" value="1"><input name="Address.City" value="Oslo"></form>`, true},
		{"a document's template", `<form method="post" action="/compta/facture/card.php?facid=1"><input type="hidden" name="action" value="builddoc">
			<select name="model"><option selected>crabe</option></select></form>`, true},
		{"a new note about a patient", `<form method="post" action="/transaction/transaction.php"><input type="hidden" name="pid" value="3"><input name="title" value="Referral"></form>`, false},
		{"a product's new price", `<form method="post" action="/product/fournisseurs.php?id=1"><input type="hidden" name="action" value="updateprice"><input name="ref_fourn"><input name="qty"><input name="tva_tx" value="20"></form>`, false},
		{"a new line of an order", `<form method="post" action="/commande/card.php?id=4"><input type="hidden" name="action" value="addline"><input name="qty" value="1"><input name="label" value="x"></form>`, false},
		{"a record not made yet", `<form method="post" action="/issue.php"><input type="hidden" name="id" value="0"><input name="title" value="New"></form>`, false},
		{"a comment", `<form method="post" action="/wp-comments-post.php"><textarea name="comment"></textarea><input name="author" value="Ann">
			<input type="hidden" name="comment_post_ID" value="7"></form>`, false},
		{"a filter", `<form method="get" action="/list.php"><input type="hidden" name="id" value="7"><input name="q" value="x"></form>`, false},
	} {
		_, forms := htmlx.Parse(page, []byte(tt.html))
		if got := EditsRecord(forms[0]); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestSavesMany(t *testing.T) {
	t.Parallel()
	page, _ := url.Parse("http://lab.test/")
	rows := func(format string, n int) string {
		var b strings.Builder
		for i := 1; i <= n; i++ {
			b.WriteString(strings.ReplaceAll(format, "#", strconv.Itoa(i)))
		}
		return `<form method="post" action="/list.php">` + b.String() + `</form>`
	}
	list := `<input name="opt[#][id]" value="v#"><input name="opt[#][title]" value="T">`
	for _, tt := range []struct {
		name, html string
		want       bool
	}{
		{"a list's options", rows(list, 11), true},
		{"registered forms", rows(`<input name="nickname_#"><input name="priority_#" value="0">`, 16), true},
		{"rules", rows(`<input type="checkbox" name="active[#]"><input type="hidden" name="id[#]]" value="rule_#">`, 16), true},
		{"rows to confirm first", strings.Replace(rows(list, 11), "/list.php", "/index.php?type=admin&func=categoriesConfirm", 1), false},
		{"two rows", rows(list, 2), false},
		{"rows for new records", rows(`<input name="opt[#][id]"><input name="opt[#][title]">`, 11), false},
		{"one record's numbered fields", rows(`<input name="answer_#" value="x">`, 11), false},
	} {
		_, forms := htmlx.Parse(page, []byte(tt.html))
		if got := SavesMany(forms[0]); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}
