// A deliberately injectable Java application over the JDK's own XML stack
// (DocumentBuilder, javax.xml.xpath, XSLTC), for validating yawast's XML
// checks. Standard library only. Run it only in the lab's network, on
// 127.0.0.1.
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayInputStream;
import java.io.StringReader;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

public class Lab {
    static final String STYLESHEET = "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:output method=\"text\"/><xsl:template match=\"/\">%s</xsl:template></xsl:stylesheet>";
    static final String SAMPLE_XSL = String.format(STYLESHEET, "Hello, <xsl:value-of select=\"/doc/name\"/>");
    static final String USERS = "<users><user><name>alice</name><email>alice@example.com</email></user><user><name>bob</name><email>bob@example.com</email></user></users>";
    static final List<String> MODES = List.of("error", "errors", "generic", "safe");

    interface Case { List<String> run(String v, boolean safe) throws Exception; }
    record Spec(String param, String sample, Case run) {}
    static final Map<String, Spec> CASES = new LinkedHashMap<>();

    static String esc(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    // The JDK's defaults: external entities and DTDs allowed, as in most
    // Java applications that don't configure their parser.
    static Document parse(String xml, boolean xinclude) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        if (xinclude) { f.setNamespaceAware(true); f.setXIncludeAware(true); }
        return f.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }

    static Document parseSafe(String xml) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }

    static String xq(String s) {
        if (!s.contains("'")) return "'" + s + "'";
        if (!s.contains("\"")) return "\"" + s + "\"";
        return "concat('" + s.replace("'", "', \"'\", '") + "')";
    }

    static String transform(String xsl) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        StringWriter out = new StringWriter();
        tf.newTransformer(new StreamSource(new StringReader(xsl)))
          .transform(new StreamSource(new StringReader("<doc><name>guest</name></doc>")), new StreamResult(out));
        return out.toString();
    }

    static {
        CASES.put("xpath", new Spec("name", "alice", (v, safe) -> {
            String q = safe ? "//user[name=" + xq(v) + "]/email" : "//user[name='" + v + "']/email";
            NodeList ns = (NodeList) XPathFactory.newInstance().newXPath().evaluate(q, parse(USERS, false), XPathConstants.NODESET);
            List<String> out = new ArrayList<>();
            for (int i = 0; i < ns.getLength(); i++) out.add(ns.item(i).getTextContent());
            return out;
        }));
        CASES.put("xmlinj", new Spec("note", "hello", (v, safe) ->
            List.of(parse("<order><note>" + (safe ? esc(v) : v) + "</note></order>", false).getElementsByTagName("note").item(0).getTextContent())));
        CASES.put("xinclude", new Spec("note", "hello", (v, safe) ->
            List.of(parse("<order xmlns:xi=\"http://www.w3.org/2001/XInclude\"><note>" + (safe ? esc(v) : v) + "</note></order>", true)
                .getElementsByTagName("note").item(0).getTextContent())));
        CASES.put("xslt", new Spec("greeting", "friend", (v, safe) ->
            List.of(transform(String.format(STYLESHEET, "Hello, " + (safe ? esc(v) : v).replace("%", "%%"))))));
        CASES.put("xsltdoc", new Spec("xsl", SAMPLE_XSL, (v, safe) -> List.of(transform(safe ? SAMPLE_XSL : v))));
        CASES.put("xxe", new Spec("", "", (body, safe) -> List.of((safe ? parseSafe(body) : parse(body, false)).getDocumentElement().getTextContent())));
    }

    static Map<String, String> params(HttpExchange ex) throws Exception {
        Map<String, String> m = new HashMap<>();
        String q = ex.getRequestURI().getRawQuery();
        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        m.put("", body);
        String ct = ex.getRequestHeaders().getFirst("Content-Type");
        for (String part : ((q == null ? "" : q) + "&" + (ct != null && ct.startsWith("application/x-www-form-urlencoded") ? body : "")).split("&")) {
            if (part.isEmpty()) continue;
            String[] kv = part.split("=", 2);
            m.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8), kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "");
        }
        return m;
    }

    static void send(HttpExchange ex, int status, String type, String body) throws Exception {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", type);
        ex.sendResponseHeaders(status, b.length);
        ex.getResponseBody().write(b);
        ex.close();
    }

    static String page(String title, String body) {
        return "<!doctype html><html><head><title>" + esc(title) + "</title></head><body><h1>" + esc(title) + "</h1>" + body + "</body></html>";
    }

    static final Pattern ROUTE = Pattern.compile("^/java/(\\w+)/(\\w+)$");

    public static void main(String[] args) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress(8000), 64);
        s.setExecutor(java.util.concurrent.Executors.newFixedThreadPool(16));
        s.createContext("/java/", ex -> {
            try {
                String path = ex.getRequestURI().getPath();
                if (path.equals("/java/ready")) { send(ex, 200, "text/plain", "ready"); return; }
                if (path.equals("/java/")) {
                    StringBuilder links = new StringBuilder(), forms = new StringBuilder();
                    for (var e : CASES.entrySet()) {
                        if (e.getKey().equals("xxe")) continue;
                        for (String m : MODES) {
                            if (e.getKey().equals("xsltdoc")) forms.append("<form method=\"post\" action=\"/java/xsltdoc/").append(m).append("\"><textarea name=\"xsl\">").append(esc(SAMPLE_XSL)).append("</textarea><button>Transform (").append(m).append(")</button></form>");
                            else links.append("<li><a href=\"/java/").append(e.getKey()).append('/').append(m).append('?').append(e.getValue().param()).append('=').append(e.getValue().sample()).append("\">").append(e.getKey()).append(" / ").append(m).append("</a></li>");
                        }
                    }
                    send(ex, 200, "text/html", page("Java XML lab", "<ul>" + links + "</ul>" + forms + "<p><a href=\"/java/openapi.json\">API</a></p>"));
                    return;
                }
                if (path.equals("/java/openapi.json")) {
                    StringBuilder p = new StringBuilder();
                    for (String m : MODES) {
                        if (p.length() > 0) p.append(',');
                        p.append("\"/xxe/").append(m).append("\":{\"post\":{\"operationId\":\"xxe-").append(m).append("\",\"summary\":\"Order\",\"requestBody\":{\"required\":true,\"content\":{\"application/xml\":{\"schema\":{\"type\":\"object\",\"xml\":{\"name\":\"order\"},\"properties\":{\"item\":{\"type\":\"string\",\"example\":\"widget\"}}}}}},\"responses\":{\"200\":{\"description\":\"Order\"}}}}");
                    }
                    send(ex, 200, "application/json", "{\"openapi\":\"3.0.3\",\"info\":{\"title\":\"Java XML lab\",\"version\":\"1\"},\"servers\":[{\"url\":\"/java\"}],\"paths\":{" + p + "}}");
                    return;
                }
                Matcher mt = ROUTE.matcher(path);
                if (!mt.matches() || !CASES.containsKey(mt.group(1)) || !MODES.contains(mt.group(2))) { send(ex, 404, "text/plain", "not found"); return; }
                Spec spec = CASES.get(mt.group(1));
                String mode = mt.group(2);
                Map<String, String> ps = params(ex);
                String v = spec.param().isEmpty() ? ps.get("") : ps.getOrDefault(spec.param(), spec.sample());
                String title = "Java: " + mt.group(1) + " (" + mode + ")";
                try {
                    List<String> rows = spec.run().run(v, mode.equals("safe"));
                    if (mode.equals("errors")) { send(ex, 200, "text/html", page(title, "<p>Saved.</p>")); return; }
                    StringBuilder b = new StringBuilder("<ul>");
                    for (String r : rows) b.append("<li>").append(esc(r)).append("</li>");
                    send(ex, 200, "text/html", page(title, b + "</ul>"));
                } catch (Throwable t) {
                    if (mode.equals("error") || mode.equals("errors")) send(ex, 500, "text/html", page(title, "<pre>" + esc(t.getClass().getName() + ": " + t.getMessage()) + "</pre>"));
                    else send(ex, 500, "text/html", page(title, "<p>An error occurred.</p>"));
                }
            } catch (Exception e) {
                try { send(ex, 500, "text/plain", "lab error"); } catch (Exception ignored) {}
            }
        });
        s.start();
    }
}
