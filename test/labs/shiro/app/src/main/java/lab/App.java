package lab;

import java.util.Collections;
import org.apache.shiro.authz.Authorizer;
import org.apache.shiro.authz.ModularRealmAuthorizer;
import org.apache.shiro.realm.text.TextConfigurationRealm;
import org.apache.shiro.spring.web.config.DefaultShiroFilterChainDefinition;
import org.apache.shiro.spring.web.config.ShiroFilterChainDefinition;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

// Shiro guards /admin/** (or SHIRO_CHAIN; sign in first: it redirects to
// /login); the rest is public.
@SpringBootApplication
@RestController
public class App {
    public static void main(String[] args) {
        SpringApplication.run(App.class, args);
    }

    @Bean
    public TextConfigurationRealm realm() {
        TextConfigurationRealm realm = new TextConfigurationRealm();
        realm.setUserDefinitions("admin=lab-admin-password,admin");
        return realm;
    }

    // The authorizer Shiro's auto-configuration wants: the realm, which
    // holds the roles.
    @Bean
    public Authorizer authorizer(TextConfigurationRealm realm) {
        return new ModularRealmAuthorizer(Collections.singletonList(realm));
    }

    @Bean
    public ShiroFilterChainDefinition shiroFilterChainDefinition() {
        DefaultShiroFilterChainDefinition chain = new DefaultShiroFilterChainDefinition();
        // SHIRO_CHAIN overrides the guarded pattern: /admin/* (one segment),
        // as many apps write it, is what CVE-2020-11989, CVE-2020-13933 and
        // CVE-2020-17523 slip past.
        String guarded = System.getenv().getOrDefault("SHIRO_CHAIN", "/admin/**");
        chain.addPathDefinition(guarded, "authc");
        chain.addPathDefinition("/**", "anon");
        return chain;
    }

    @GetMapping("/")
    public String home() {
        return "<html><body><h1>Lab</h1><a href=\"/admin/settings\">Settings</a></body></html>";
    }

    @GetMapping("/login")
    public String login() {
        return "<html><body><form method=\"post\"><input name=\"username\"><input name=\"password\" type=\"password\"></form></body></html>";
    }

    @GetMapping("/admin/{page}")
    public String admin(@PathVariable String page) {
        return "<html><body><h1>Administration: " + page + "</h1></body></html>";
    }
}
