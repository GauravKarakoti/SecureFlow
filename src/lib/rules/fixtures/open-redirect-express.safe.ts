import express, { Request, Response } from "express";

const app = express();

const ALLOWED_DOMAINS = ["example.com", "app.example.com"];

function isValidRedirect(url: string): boolean {
  try {
    const parsed = new URL(url, "https://example.com");
    return ALLOWED_DOMAINS.includes(parsed.hostname);
  } catch {
    return false;
  }
}

// Safe 1: Constant literal redirect
app.get("/home", (_req: Request, res: Response) => {
  res.redirect("/dashboard");
});

// Safe 2: Constant status code and literal URL
app.get("/old-portal", (_req: Request, res: Response) => {
  res.redirect(301, "/new-portal");
});

// Safe 3: Validated relative path check
app.get("/login", (req: Request, res: Response) => {
  const next = req.query.next as string;
  if (next && next.startsWith("/") && !next.startsWith("//")) {
    res.redirect(next);
  } else {
    res.redirect("/home");
  }
});

// Safe 4: Validated against allowlist helper
app.get("/oauth/callback", (req: Request, res: Response) => {
  const returnUrl = req.query.returnUrl as string;
  if (returnUrl && isValidRedirect(returnUrl)) {
    res.redirect(returnUrl);
  } else {
    res.redirect("/welcome");
  }
});

// Safe 5: Template string with hardcoded path prefix
app.get("/profile/:id", (req: Request, res: Response) => {
  const id = req.params.id;
  res.redirect(`/users/${id}`);
});
