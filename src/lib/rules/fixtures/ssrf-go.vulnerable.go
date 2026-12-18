package proxy

import (
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
)

func FetchAvatarHandler(w http.ResponseWriter, r *http.Request) {
	targetUrl := r.URL.Query().Get("url")
	resp, err := http.Get(targetUrl)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(w, resp.Body)
}

func WebhookProxyHandler(w http.ResponseWriter, r *http.Request) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, r.FormValue("webhook_url"), nil)
	if err != nil {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}
	client := &http.Client{}
	_, _ = client.Do(req)
}

func GinHeadHandler(c *gin.Context) {
	endpoint := c.Query("endpoint")
	resp, err := http.Head(endpoint)
	if err != nil {
		c.Status(http.StatusBadGateway)
		return
	}
	_ = resp.Body.Close()
	c.Status(http.StatusOK)
}
