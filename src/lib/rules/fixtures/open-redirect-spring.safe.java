package com.example.auth.controller;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.view.RedirectView;

import java.io.IOException;
import java.net.URI;
import java.util.Set;

@Controller
public class SafeRedirectController {

    private static final Set<String> ALLOWED_HOSTS = Set.of("app.secureflow.dev", "docs.secureflow.dev");

    @GetMapping("/home")
    public String home() {
        return "redirect:/dashboard";
    }

    @GetMapping("/login/callback")
    public String loginCallback(@RequestParam("next") String next) {
        if (next != null && next.startsWith("/") && !next.startsWith("//")) {
            return "redirect:" + next;
        }
        return "redirect:/dashboard";
    }

    @GetMapping("/oauth/redirect")
    public RedirectView oauthRedirect(@RequestParam("redirect_url") String redirectUrl) {
        URI parsed = URI.create(redirectUrl);
        if (ALLOWED_HOSTS.contains(parsed.getHost())) {
            return new RedirectView(redirectUrl);
        }
        return new RedirectView("/dashboard");
    }

    @GetMapping("/legacy/safe")
    public void legacySafe(HttpServletResponse response) throws IOException {
        response.sendRedirect("/welcome");
    }
}
