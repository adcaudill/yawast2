package lab;

import java.io.IOException;
import java.io.PrintWriter;
import java.util.Hashtable;
import javax.naming.Context;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

// People by title, through JNDI. The filter is concatenated, or (safe) given
// as a template with arguments, which JNDI escapes. Exceptions are shown.
public class People extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        boolean safe = "true".equals(getInitParameter("safe"));
        String title = req.getParameter("title");
        if (title == null) title = "";
        resp.setContentType("text/html;charset=UTF-8");
        PrintWriter out = resp.getWriter();
        out.println("<html><body><h1>People: " + esc(title) + "</h1>");
        Hashtable<String, String> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, "ldap://openldap:389/dc=example,dc=org");
        env.put(Context.SECURITY_PRINCIPAL, "cn=admin,dc=example,dc=org");
        env.put(Context.SECURITY_CREDENTIALS, "admin-lab-password");
        try {
            InitialDirContext ctx = new InitialDirContext(env);
            SearchControls sc = new SearchControls();
            sc.setSearchScope(SearchControls.SUBTREE_SCOPE);
            sc.setReturningAttributes(new String[] {"cn", "mail"});
            NamingEnumeration<SearchResult> r = safe
                ? ctx.search("ou=people", "(&(objectClass=person)(title={0}))", new Object[] {title}, sc)
                : ctx.search("ou=people", "(&(objectClass=person)(title=" + title + "))", sc);
            out.println("<ul>");
            int n = 0;
            while (r.hasMore()) {
                SearchResult e = r.next();
                out.println("<li>" + esc(String.valueOf(e.getAttributes().get("cn").get())) + "</li>");
                n++;
            }
            out.println("</ul>");
            if (n == 0) out.println("<p>Nobody has that title.</p>");
            ctx.close();
        } catch (NamingException e) {
            resp.setStatus(500);
            out.println("<pre>" + esc(e.toString()) + "</pre>");
        }
        out.println("</body></html>");
    }

    private static String esc(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}
