package lab;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.security.SecureRandom;
import java.util.HexFormat;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Configuration;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.MessagingException;
import org.springframework.messaging.simp.config.ChannelRegistration;
import org.springframework.messaging.simp.config.MessageBrokerRegistry;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.ChannelInterceptor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.socket.config.annotation.EnableWebSocketMessageBroker;
import org.springframework.web.socket.config.annotation.StompEndpointRegistry;
import org.springframework.web.socket.config.annotation.WebSocketMessageBrokerConfigurer;
import org.springframework.web.socket.server.support.HttpSessionHandshakeInterceptor;

// STOMP over WebSocket as Spring's guide sets it up, with the HTTP
// session's visitor copied into the socket (HttpSessionHandshakeInterceptor)
// and CONNECT refused without one.
//   /open/stomp     setAllowedOriginPatterns("*"): any origin (vulnerable)
//   /checked/stomp  Spring's default: the same origin only (403 otherwise)
@SpringBootApplication
public class Lab {
    public static void main(String[] args) {
        SpringApplication.run(Lab.class, args);
    }
}

@RestController
class Page {
    @GetMapping(value = "/", produces = "text/html")
    String index(HttpServletRequest req, HttpSession session) {
        if (session.getAttribute("visitor") == null) {
            byte[] b = new byte[3];
            new SecureRandom().nextBytes(b);
            session.setAttribute("visitor", "visitor-" + HexFormat.of().formatHex(b));
        }
        String host = req.getHeader("Host");
        return "<!doctype html><title>Desk</title><h1>Desk</h1>"
            + "<script src=\"https://cdn.jsdelivr.net/npm/@stomp/stompjs@7/bundles/stomp.umd.min.js\"></script><script>"
            + "const open = new StompJs.Client({ brokerURL: \"ws://" + host + "/open/stomp\" }); open.activate();"
            + "const checked = new StompJs.Client({ brokerURL: \"ws://" + host + "/checked/stomp\" }); checked.activate();"
            + "</script>";
    }
}

@Configuration
@EnableWebSocketMessageBroker
class Stomp implements WebSocketMessageBrokerConfigurer {
    @Override
    public void registerStompEndpoints(StompEndpointRegistry registry) {
        registry.addEndpoint("/open/stomp").setAllowedOriginPatterns("*").addInterceptors(new HttpSessionHandshakeInterceptor());
        registry.addEndpoint("/checked/stomp").addInterceptors(new HttpSessionHandshakeInterceptor());
    }

    @Override
    public void configureMessageBroker(MessageBrokerRegistry registry) {
        registry.enableSimpleBroker("/topic");
    }

    @Override
    public void configureClientInboundChannel(ChannelRegistration registration) {
        registration.interceptors(new ChannelInterceptor() {
            @Override
            public Message<?> preSend(Message<?> message, MessageChannel channel) {
                StompHeaderAccessor acc = StompHeaderAccessor.wrap(message);
                if (StompCommand.CONNECT.equals(acc.getCommand())) {
                    var attrs = acc.getSessionAttributes();
                    if (attrs == null || attrs.get("visitor") == null) {
                        throw new MessagingException("no session");
                    }
                }
                return message;
            }
        });
    }
}
