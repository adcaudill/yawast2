package lab;

import java.io.*;
import java.util.Base64;
import javax.servlet.ServletException;
import javax.servlet.http.*;

// A profile cookie and a hidden form field holding a Java serialized
// object, read with ObjectInputStream (the flaw); Tomcat's error page shows
// the exception, as many deployments do.
public class ProfileServlet extends HttpServlet {
    static String encode(Object o) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(b)) { out.writeObject(o); }
        return Base64.getEncoder().encodeToString(b.toByteArray());
    }
    static Profile decode(String s) throws IOException, ClassNotFoundException {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(s)))) {
            return (Profile) in.readObject();
        }
    }
    static String esc(String s) { return s.replace("&", "&amp;").replace("<", "&lt;"); }

    @Override protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        Profile p = new Profile("alice", "member");
        String raw = null;
        if (req.getCookies() != null) for (Cookie c : req.getCookies()) if (c.getName().equals("profile")) raw = c.getValue();
        if (raw == null) {
            Cookie c = new Cookie("profile", encode(p));
            c.setPath("/");
            resp.addCookie(c);
        } else {
            try { p = decode(raw); } catch (ClassNotFoundException e) { throw new ServletException(e); }
        }
        page(resp, p);
    }

    @Override protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        try { page(resp, decode(req.getParameter("state"))); } catch (ClassNotFoundException e) { throw new ServletException(e); }
    }

    void page(HttpServletResponse resp, Profile p) throws IOException {
        resp.setContentType("text/html");
        resp.getWriter().write("<html><body><h1>Profile</h1><p>Signed in as " + esc(p.name) + " (" + esc(p.role) + ")</p>"
            + "<form method='post' action='/profile'><input type='hidden' name='state' value='" + encode(p)
            + "'><button>Refresh</button></form></body></html>");
    }
}
