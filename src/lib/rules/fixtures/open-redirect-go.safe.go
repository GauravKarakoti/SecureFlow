package handlers

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

var allowedHosts = map[string]bool{
	"app.secureflow.dev":  true,
	"docs.secureflow.dev": true,
}

func SafeConstantRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func SafeRelativeRedirect(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") {
		http.Redirect(w, r, next, http.StatusFound)
		return
	}
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func SafeAllowlistedGinRedirect(c *gin.Context) {
	target := c.Query("redirect_url")
	parsed, err := url.Parse(target)
	if err == nil && allowedHosts[parsed.Host] {
		c.Redirect(http.StatusFound, target)
		return
	}
	c.Redirect(http.StatusFound, "/home")
}
