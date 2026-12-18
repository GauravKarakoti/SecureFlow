package proxy

import (
	"io"
	"net"
	"net/http"
	"net/url"
)

var allowedWebhookHosts = map[string]bool{
	"api.github.com":  true,
	"hooks.slack.com": true,
}

func StaticHealthCheck(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get("https://api.github.com/status")
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(w, resp.Body)
}

func SafeAllowlistedFetch(w http.ResponseWriter, r *http.Request) {
	targetUrl := r.URL.Query().Get("url")
	parsed, err := url.Parse(targetUrl)
	if err != nil || parsed.Scheme != "https" || !allowedWebhookHosts[parsed.Host] {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}
	ip := net.ParseIP(parsed.Hostname())
	if ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
		http.Error(w, "private network blocked", http.StatusForbidden)
		return
	}
	resp, err := http.Get(targetUrl)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(w, resp.Body)
}
