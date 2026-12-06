package lab;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseBody;

/** The same handler in a Spring Boot executable JAR (embedded Tomcat). */
@SpringBootApplication
public class App {
    public static void main(String[] args) { SpringApplication.run(App.class, args); }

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
