// The lab's shared pattern on the JDK's java.util.regex, which backtracks.
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

public class Main {
    static final Pattern NAME = Pattern.compile("^(\\w+\\s?)*$");

    public static void main(String[] args) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress(8000), 0);
        s.setExecutor(Executors.newFixedThreadPool(8));
        s.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath(), body;
            if (path.equals("/search")) {
                String q = "";
                String raw = ex.getRequestURI().getRawQuery();
                if (raw != null) for (String kv : raw.split("&")) if (kv.startsWith("q=")) q = URLDecoder.decode(kv.substring(2), StandardCharsets.UTF_8);
                body = NAME.matcher(q).matches() ? "valid" : "invalid";
            } else {
                body = "<!doctype html><title>ReDoS lab: Java</title><h1>Java</h1><form action=\"/search\"><input name=\"q\" value=\"alice\"><button>Search</button></form>";
            }
            byte[] b = body.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", body.startsWith("<") ? "text/html; charset=utf-8" : "text/plain");
            ex.sendResponseHeaders(200, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        s.start();
    }
}
