// A product search that formats its results heading with Apache Commons
// Text's interpolator, user input included: vulnerable with 1.9
// (CVE-2022-42889), not with 1.10, whose default lookups leave out script,
// dns, and url. It sets a JSESSIONID, as servlet containers do.
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import org.apache.commons.text.StringEscapeUtils;
import org.apache.commons.text.StringSubstitutor;

public class App {
    public static void main(String[] args) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress(8080), 0);
        s.createContext("/", ex -> {
            String q = "shoes";
            String raw = ex.getRequestURI().getRawQuery();
            if (raw != null) {
                for (String kv : raw.split("&")) {
                    if (kv.startsWith("q=")) q = URLDecoder.decode(kv.substring(2), StandardCharsets.UTF_8);
                }
            }
            String heading;
            try {
                heading = StringSubstitutor.createInterpolator().replace("Results for " + q);
            } catch (Exception e) {
                heading = "Results";
            }
            byte[] body = ("<html><head><title>Acme Search</title></head><body><h1>" + StringEscapeUtils.escapeHtml4(heading)
                + "</h1><a href=\"/search?q=boots\">Boots</a></body></html>").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            ex.getResponseHeaders().add("Set-Cookie", "JSESSIONID=" + Long.toHexString(System.nanoTime()) + "; Path=/; HttpOnly");
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        s.start();
    }
}
