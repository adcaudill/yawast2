package lab;

import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import org.springframework.web.servlet.support.AbstractAnnotationConfigDispatcherServletInitializer;

/** A minimal Spring MVC app with one handler that binds request parameters to an object. */
public class App extends AbstractAnnotationConfigDispatcherServletInitializer {
    @Override protected Class<?>[] getRootConfigClasses() { return null; }
    @Override protected Class<?>[] getServletConfigClasses() { return new Class<?>[] {Config.class}; }
    @Override protected String[] getServletMappings() { return new String[] {"/"}; }

    @Configuration @EnableWebMvc @ComponentScan("lab")
    public static class Config {}

    public static class Greeting {
        private String name = "world";
        public String getName() { return name; }
        public void setName(String name) { this.name = name; }
    }

    @Controller
    public static class Greetings {
        @RequestMapping("/greeting")
        @ResponseBody
        public String greeting(Greeting g) { return "Hello, " + g.getName(); }

        @RequestMapping("/")
        @ResponseBody
        public String home() { return "<a href=\"/greeting?name=friend\">greeting</a>"; }
    }
}
