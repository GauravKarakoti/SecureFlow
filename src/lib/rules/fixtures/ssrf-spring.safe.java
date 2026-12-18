package com.example.proxy.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.reactive.function.client.WebClient;

import java.net.InetAddress;
import java.net.URI;
import java.util.Set;

@RestController
public class SafeProxyController {

    private static final Set<String> ALLOWED_HOSTS = Set.of("api.github.com", "hooks.slack.com");
    private final RestTemplate restTemplate = new RestTemplate();
    private final WebClient webClient = WebClient.create();

    @GetMapping("/health/upstream")
    public String upstreamHealth() {
        return restTemplate.getForObject("https://api.github.com/status", String.class);
    }

    @GetMapping("/proxy/allowlisted")
    public String fetchAllowlisted(@RequestParam("url") String url) throws Exception {
        URI parsed = URI.create(url);
        if (!"https".equals(parsed.getScheme()) || !ALLOWED_HOSTS.contains(parsed.getHost())) {
            throw new IllegalArgumentException("Untrusted host");
        }
        InetAddress addr = InetAddress.getByName(parsed.getHost());
        if (addr.isSiteLocalAddress() || addr.isLoopbackAddress() || addr.isLinkLocalAddress()) {
            throw new SecurityException("Private network address blocked");
        }
        return restTemplate.getForObject(url, String.class);
    }

    @GetMapping("/proxy/static-webclient")
    public String fetchStaticWebClient() {
        return webClient.get().uri(URI.create("https://api.github.com/zen")).retrieve().bodyToMono(String.class).block();
    }
}
