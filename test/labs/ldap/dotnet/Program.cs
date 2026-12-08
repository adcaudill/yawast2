// System.DirectoryServices.Protocols: a person by mail; exceptions are
// shown. /safe/ escapes the value (RFC 4515) first.
using System.DirectoryServices.Protocols;
using System.Net;
using System.Text;

var app = WebApplication.Create(args);

static string Escape(string s)
{
    var b = new StringBuilder();
    foreach (var c in s)
        b.Append(c is '\\' or '*' or '(' or ')' or '\0' ? $"\\{(int)c:x2}" : c.ToString());
    return b.ToString();
}

IResult Find(string mail, bool safe)
{
    mail ??= "";
    var v = safe ? Escape(mail) : mail;
    var page = new StringBuilder($"<html><body><h1>Find: {WebUtility.HtmlEncode(mail)}</h1>");
    try
    {
        using var c = new LdapConnection(new LdapDirectoryIdentifier("openldap", 389));
        c.SessionOptions.ProtocolVersion = 3;
        c.AuthType = AuthType.Basic;
        c.Bind(new NetworkCredential("cn=admin,dc=example,dc=org", "admin-lab-password"));
        var r = (SearchResponse)c.SendRequest(new SearchRequest("ou=people,dc=example,dc=org", $"(mail={v})", SearchScope.Subtree, "cn"));
        if (r.Entries.Count == 0) page.Append("<p>Nobody has that address.</p>");
        foreach (SearchResultEntry e in r.Entries) page.Append($"<p>{WebUtility.HtmlEncode(e.Attributes["cn"][0].ToString())}</p>");
    }
    catch (Exception e)
    {
        page.Append($"<pre>{WebUtility.HtmlEncode(e.GetType().FullName + ": " + e.Message)}</pre>");
        return Results.Content(page + "</body></html>", "text/html", statusCode: 500);
    }
    return Results.Content(page + "</body></html>", "text/html");
}

app.MapGet("/", () => Results.Content("<html><body><a href=\"/find?mail=alice@example.org\">alice</a> <a href=\"/safe/find?mail=alice@example.org\">alice (safe)</a></body></html>", "text/html"));
app.MapGet("/find", (string mail) => Find(mail, false));
app.MapGet("/safe/find", (string mail) => Find(mail, true));
app.Run();
