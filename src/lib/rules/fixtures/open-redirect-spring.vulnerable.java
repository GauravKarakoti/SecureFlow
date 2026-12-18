package com.example.auth.controller;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.view.RedirectView;

import java.io.IOException;

@Controller
public class RedirectController {

    @GetMapping("/login/callback")
    public String loginCallback(@RequestParam("next") String next) {
        return "redirect:" + next;
    }

    @GetMapping("/oauth/redirect")
    public RedirectView oauthRedirect(@RequestParam("redirect_url") String redirectUrl) {
        return new RedirectView(redirectUrl);
    }

    @GetMapping("/legacy/bounce")
    public void legacyBounce(jakarta.servlet.http.HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.sendRedirect(request.getParameter("target"));
    }

    @GetMapping("/portal/forward")
    public ModelAndView portalForward(@RequestParam("returnUrl") String returnUrl) {
        return new ModelAndView("redirect:" + returnUrl);
    }
}
