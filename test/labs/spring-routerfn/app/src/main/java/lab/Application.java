package lab;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.core.io.FileSystemResource;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerResponse;

// Static files served by the functional web framework (WebFlux.fn) from a
// directory on disk, as its documentation shows: RouterFunctions.resources
// with a FileSystemResource. Before 6.1.13 (CVE-2024-38816), and 6.1.14
// (CVE-2024-38819), the request's path could climb out of it.
@SpringBootApplication
public class Application {
    public static void main(String[] args) {
        SpringApplication.run(Application.class, args);
    }

    @Bean
    RouterFunction<ServerResponse> routes() {
        return RouterFunctions.resources("/files/**", new FileSystemResource("/app/files/"))
            .and(RouterFunctions.route().GET("/", r -> ServerResponse.ok().contentType(MediaType.TEXT_HTML)
                .bodyValue("<!doctype html><title>Files</title><link rel=\"stylesheet\" href=\"/files/site.css\">"
                    + "<h1>Files</h1><a href=\"/files/readme.txt\">readme</a>")).build());
    }
}
