package lab;

import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.security.SecureRandom;
import java.util.HexFormat;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

// A Spring Boot app with a visitor's account page. Spring MVC reads ";" as
// the start of matrix variables, so /account;anything is /account.
// NOSTORE=1 marks the account page Cache-Control: no-store, as Spring
// Security does by default.
@SpringBootApplication
public class Lab {
    public static void main(String[] args) {
        SpringApplication.run(Lab.class, args);
    }
}

@RestController
class Pages {
    static final boolean NO_STORE = "1".equals(System.getenv("NOSTORE"));

    static String visitor(HttpSession session) {
        if (session.getAttribute("visitor") == null) {
            byte[] b = new byte[3];
            new SecureRandom().nextBytes(b);
            session.setAttribute("visitor", "visitor-" + HexFormat.of().formatHex(b));
        }
        return (String) session.getAttribute("visitor");
    }

    @GetMapping(value = "/", produces = "text/html")
    String index(HttpSession session) {
        visitor(session);
        return "<!doctype html><title>Shop</title><link rel=\"stylesheet\" href=\"/static/app.css\">"
            + "<h1>Shop</h1><a href=\"/account\">Your account</a>";
    }

    @GetMapping(value = "/account", produces = "text/html")
    String account(HttpSession session, HttpServletResponse resp) {
        if (NO_STORE) {
            resp.setHeader("Cache-Control", "no-store");
        }
        return "<!doctype html><title>Account</title><link rel=\"stylesheet\" href=\"/static/app.css\">"
            + "<h1>Your account</h1><p>Signed in as " + visitor(session) + "</p><p>Card ending 4242, balance $1,234.56</p>";
    }
}
