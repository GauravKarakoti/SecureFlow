package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func StdlibRedirect(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	http.Redirect(w, r, next, http.StatusFound)
}

func StdlibDirectRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.FormValue("redirect_url"), http.StatusFound)
}

func GinRedirect(c *gin.Context) {
	target := c.Query("return_url")
	c.Redirect(http.StatusFound, target)
}
