# Enforce Strict CORS Policies

## Why It Matters

Configuring Cross-Origin Resource Sharing (CORS) with wildcard origins (`Access-Control-Allow-Origin: *`) on authenticated or private endpoints allows malicious third-party websites to execute cross-origin requests via victim browsers and read confidential responses.

## Vulnerable Example

```javascript
// Vulnerable: wildcard origin allows any website to read API responses
app.use(cors({ origin: "*", credentials: true }));
```

## How to Fix

Explicitly declare allowed domain origins, or evaluate origin headers dynamically against an approved domain allowlist.

## Remediated Example

```javascript
// Remediated: allow only specific trusted frontends
const ALLOWED_ORIGINS = new Set(["https://app.secureflow.dev"]);

app.use(
  cors({
    origin: (origin, callback) => {
      if (!origin || ALLOWED_ORIGINS.has(origin)) {
        callback(null, true);
      } else {
        callback(new Error("CORS origin forbidden"));
      }
    },
    credentials: true,
  }),
);
```

## Supported Languages & Frameworks

CORS and cookie security rules (`SEC_CORS_WILDCARD_CREDENTIALS`, `SEC_CORS_ORIGIN_REFLECTION`, `SEC_COOKIE_MISSING_HTTPONLY`, `SEC_COOKIE_MISSING_SECURE`, `SEC_COOKIE_MISSING_SAMESITE`) apply across:

- **JavaScript / TypeScript (Express / Node)** (`cors()`, `res.setHeader()`, `res.cookie()`, `session()`)
- **Python (Flask / Django / FastAPI)** (`CORSMiddleware`, `CORS_ALLOW_ALL_ORIGINS`, `set_cookie()`)
- **Java (Spring / Servlet)** (`CorsRegistry`, `@CrossOrigin`, `ResponseCookie`, `HttpServletResponse` headers, `Cookie`)
- **Go (`net/http`, Gin, Echo, Fiber)** (`cors.Config`, `w.Header().Set()`, `http.SetCookie` / `&http.Cookie{}`, Gin `c.SetCookie()` + `c.SetSameSite()`, `fiber.Cookie`)

### Java (Spring) Example

```java
registry.addMapping("/api/**")
        .allowedOrigins("https://app.secureflow.dev")
        .allowCredentials(true);

ResponseCookie cookie = ResponseCookie.from("session", token)
        .httpOnly(true)
        .secure(true)
        .sameSite("Lax")
        .path("/")
        .build();
```

### Go (`net/http` & Gin) Example

```go
http.SetCookie(w, &http.Cookie{
	Name:     "session",
	Value:    token,
	Path:     "/",
	HttpOnly: true,
	Secure:   true,
	SameSite: http.SameSiteLaxMode,
})

c.SetSameSite(http.SameSiteStrictMode)
c.SetCookie("auth_token", token, 3600, "/", "", true, true)
```

## Configuration References

- [`.secureflow.yml`](../../.secureflow.yml) - Repository-level YAML configuration.
- [`.secureflow.json`](../../.secureflow.json) - Repository-level JSON configuration.
