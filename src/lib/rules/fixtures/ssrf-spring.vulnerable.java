package com.example.proxy.controller;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.reactive.function.client.WebClient;

import java.net.URI;
import java.net.URL;

@RestController
public class ProxyController {

    private final RestTemplate restTemplate = new RestTemplate();
    private final WebClient webClient = WebClient.create();

    @GetMapping("/proxy/fetch")
    public String fetchAvatar(@RequestParam("url") String url) {
        return restTemplate.getForObject(url, String.class);
    }

    @PostMapping("/proxy/webhook")
    public String dispatchWebhook(HttpServletRequest request) {
        String webhookUrl = request.getParameter("webhook_url");
        return restTemplate.postForObject(webhookUrl, "{}", String.class);
    }

    @GetMapping("/proxy/webclient")
    public String fetchWithWebClient(@RequestParam("target_url") String targetUrl) {
        return webClient.get().uri(URI.create(targetUrl)).retrieve().bodyToMono(String.class).block();
    }

    @GetMapping("/proxy/url")
    public int checkEndpoint(HttpServletRequest request) throws Exception {
        var conn = new URL(request.getParameter("endpoint")).openConnection();
        return conn.getContentLength();
    }
}
