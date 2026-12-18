package com.example.security.config;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.Set;

@Configuration
public class SafeWebConfig implements WebMvcConfigurer {

    private static final Set<String> ALLOWED_ORIGINS = Set.of("https://app.secureflow.dev");

    @Override
    public void addCorsMappings(CorsRegistry registry) {
        registry.addMapping("/api/**")
                .allowedOrigins("https://app.secureflow.dev")
                .allowCredentials(true);
    }

    public void allowlistOrigin(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (ALLOWED_ORIGINS.contains(origin)) {
            response.setHeader("Access-Control-Allow-Origin", origin);
            response.setHeader("Access-Control-Allow-Credentials", "true");
        }
    }

    public void issueSecureCookies(HttpServletResponse response, String token) {
        ResponseCookie springCookie = ResponseCookie.from("session", token)
                .httpOnly(true)
                .secure(true)
                .sameSite("Lax")
                .path("/")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, springCookie.toString());

        Cookie legacyCookie = new Cookie("JSESSIONID", token);
        legacyCookie.setHttpOnly(true);
        legacyCookie.setSecure(true);
        legacyCookie.setAttribute("SameSite", "Strict");
        legacyCookie.setPath("/");
        response.addCookie(legacyCookie);
    }
}
