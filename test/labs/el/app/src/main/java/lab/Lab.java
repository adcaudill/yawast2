package lab;

import jakarta.el.ELContext;
import jakarta.el.ELManager;
import jakarta.el.ExpressionFactory;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import ognl.Ognl;
import ognl.OgnlContext;
import org.apache.commons.jexl3.JexlBuilder;
import org.apache.commons.jexl3.JexlEngine;
import org.apache.commons.jexl3.MapContext;
import org.mvel2.MVEL;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.expression.common.TemplateParserContext;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;

/**
 * A deliberately injectable application over real expression language
 * engines, for validating yawast's expression language checks. Each case
 * evaluates user input the way vulnerable applications do: the whole value
 * as an expression, or the value inside a template whose ${...}, #{...}, or
 * %{...} is evaluated. Run it only in the lab's network, on 127.0.0.1.
 */
@SpringBootApplication
@RestController
@RequestMapping("/el")
public class Lab {
    public static void main(String[] args) { SpringApplication.run(Lab.class, args); }

    static final SpelExpressionParser SPEL = new SpelExpressionParser();
    static final ExpressionFactory EL = ExpressionFactory.newInstance();
    static final JexlEngine JEXL = new JexlBuilder().create();
    static final Pattern STRUTS = Pattern.compile("%\\{(.+?)\\}");

    static Object ognl(String expr) throws Exception {
        // As older Struts configurations did: static and member access allowed.
        OgnlContext ctx = Ognl.createDefaultContext(null, new AllowAll());
        return Ognl.getValue(expr, ctx, (Object) null);
    }

    interface Eval { Object eval(String q) throws Exception; }

    /** The cases: how each engine meets the input. */
    static final Map<String, Eval> CASES = new java.util.LinkedHashMap<>();
    static {
        // SpEL: the value is the expression (parser.parseExpression(input)).
        CASES.put("spel-expr", q -> SPEL.parseExpression(q).getValue(new StandardEvaluationContext()));
        // SpEL template: "Hello " + input, with #{...} evaluated.
        CASES.put("spel-template", q -> SPEL.parseExpression("Hello " + q, new TemplateParserContext()).getValue(new StandardEvaluationContext()));
        // Jakarta EL: "Hello " + input as a value expression, ${...} and #{...} evaluated.
        CASES.put("jakarta-template", q -> {
            ELManager m = new ELManager();
            ELContext c = m.getELContext();
            return EL.createValueExpression(c, "Hello " + q, Object.class).getValue(c);
        });
        // OGNL: the value is the expression.
        CASES.put("ognl-expr", Lab::ognl);
        // Struts-style: %{...} in the value evaluated as OGNL (TextParseUtil).
        CASES.put("ognl-struts", q -> {
            Matcher mt = STRUTS.matcher(q);
            StringBuilder out = new StringBuilder();
            while (mt.find()) mt.appendReplacement(out, Matcher.quoteReplacement(String.valueOf(ognl(mt.group(1)))));
            mt.appendTail(out);
            return out.toString();
        });
        // MVEL: the value is the expression.
        CASES.put("mvel-expr", q -> MVEL.eval(q, new HashMap<String, Object>()));
        // JEXL: the value is the expression.
        CASES.put("jexl-expr", q -> JEXL.createExpression(q).evaluate(new MapContext()));
    }
    static final List<String> MODES = List.of("error", "errors", "generic", "blind", "safe");

    static String page(String title, String body) {
        String t = HtmlUtils.htmlEscape(title);
        return "<!doctype html><html><head><title>" + t + "</title></head><body><h1>" + t + "</h1>" + body + "</body></html>";
    }

    @GetMapping("/{name}/{mode}")
    public ResponseEntity<String> run(@PathVariable String name, @PathVariable String mode, @RequestParam(defaultValue = "") String q) {
        Eval e = CASES.get(name);
        if (e == null || !MODES.contains(mode)) return ResponseEntity.notFound().build();
        String title = name + " (" + mode + ")";
        if (mode.equals("safe")) {
            // The input is shown, never evaluated.
            return ResponseEntity.ok(page(title, "<p>Result: " + HtmlUtils.htmlEscape(q) + "</p>"));
        }
        try {
            Object v = e.eval(q);
            if (mode.equals("blind")) return ResponseEntity.ok(page(title, "<p>Thank you.</p>"));
            // errors: the result is used, not shown; exceptions are.
            if (mode.equals("errors")) return ResponseEntity.ok(page(title, "<p>Saved.</p>"));
            return ResponseEntity.ok(page(title, "<p>Result: " + HtmlUtils.htmlEscape(String.valueOf(v)) + "</p>"));
        } catch (Throwable ex) {
            if (mode.equals("error") || mode.equals("errors")) {
                return ResponseEntity.status(500).body(page(title, "<pre>" + HtmlUtils.htmlEscape(ex.getClass().getName() + ": " + ex.getMessage()) + "</pre>"));
            }
            if (mode.equals("blind")) return ResponseEntity.ok(page(title, "<p>Thank you.</p>"));
            return ResponseEntity.status(500).body(page(title, "<p>An error occurred.</p>"));
        }
    }

    @GetMapping("/")
    public String index() {
        StringBuilder b = new StringBuilder("<ul>");
        for (String c : CASES.keySet()) {
            String sample = c.endsWith("expr") ? "7" : "guest";
            for (String m : MODES) b.append("<li><a href=\"/el/").append(c).append('/').append(m).append("?q=").append(sample).append("\">").append(c).append(" / ").append(m).append("</a></li>");
        }
        return page("Expression language lab", b + "</ul>");
    }

    @GetMapping("/ready")
    public String ready() { return "ready"; }
}
