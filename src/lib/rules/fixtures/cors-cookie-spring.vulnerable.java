package com.example.security.config;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class InsecureWebConfig implements WebMvcConfigurer {

    @Override
    public void addCorsMappings(CorsRegistry registry) {
        registry.addMapping("/api/**")
                .allowedOrigins("*")
                .allowCredentials(true);
    }

    public void reflectOrigin(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        response.setHeader("Access-Control-Allow-Origin", origin);
        response.setHeader("Access-Control-Allow-Credentials", "true");
    }

    public void issueCookies(HttpServletResponse response, String token) {
        ResponseCookie springCookie = ResponseCookie.from("session", token)
                .path("/")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, springCookie.toString());

        Cookie legacyCookie = new Cookie("JSESSIONID", token);
        legacyCookie.setPath("/");
        response.addCookie(legacyCookie);
    }
}
