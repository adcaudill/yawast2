package com.vulhub.authzvuln;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.server.ResponseStatusException;

@Controller
public class DemoController {
    // vulhub's demo answers every /admin/* with the admin page; here, as
    // in a real application, only pages that exist are served (the name
    // trimmed, as applications often do), so a scanner's control for a
    // page that doesn't exist gets a 404.
    @GetMapping("/admin/{name}")
    public String Admin(@PathVariable String name){
        if (!name.trim().equals("index")) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return "admin";
    }

    @GetMapping("/")
    public String User(){
        return "index";
    }
}
