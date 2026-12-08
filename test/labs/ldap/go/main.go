// go-ldap: a member's mail by name; errors are shown. /safe/ escapes with
// ldap.EscapeFilter.
package main

import (
	"fmt"
	"html"
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func member(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		v := name
		if safe {
			v = ldap.EscapeFilter(name)
		}
		fmt.Fprintf(w, "<html><body><h1>Member: %s</h1>", html.EscapeString(name))
		defer fmt.Fprint(w, "</body></html>")
		l, err := ldap.DialURL("ldap://openldap:389")
		if err != nil {
			fmt.Fprint(w, "<p>Directory unavailable.</p>")
			return
		}
		defer l.Close()
		if err := l.Bind("cn=admin,dc=example,dc=org", "admin-lab-password"); err != nil {
			fmt.Fprint(w, "<p>Directory unavailable.</p>")
			return
		}
		sr, err := l.Search(ldap.NewSearchRequest("ou=people,dc=example,dc=org", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
			fmt.Sprintf("(&(objectClass=inetOrgPerson)(givenName=%s))", v), []string{"mail"}, nil))
		if err != nil {
			fmt.Fprintf(w, "<p>Error: %s</p>", html.EscapeString(err.Error()))
			return
		}
		if len(sr.Entries) == 0 {
			fmt.Fprint(w, "<p>No such member.</p>")
			return
		}
		for _, e := range sr.Entries {
			fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(e.GetAttributeValue("mail")))
		}
	}
}

func main() {
	http.HandleFunc("/member", member(false))
	http.HandleFunc("/safe/member", member(true))
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><h1>Members</h1><a href="/member?name=Alice">Alice</a> <a href="/safe/member?name=Alice">Alice (safe)</a></body></html>`)
	})
	_ = http.ListenAndServe(":8080", nil)
}
