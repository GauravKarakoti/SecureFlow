# Framework-Aware Web Security Rules Reference

SecureFlow runs deterministic framework-aware rules across **JavaScript/TypeScript**, **Python**, **Java (Spring / Servlet)**, and **Go (`net/http`, Gin, Echo, Fiber, Chi)** using shared language and framework detection ([language-detector.ts](../src/lib/scanner/language-detector.ts)).

## Supported Languages & Rule Families

| Rule Family                            | Rule IDs (CWE)                                                                                                                                                                                               | Supported Frameworks & Stacks                                                                                                                                                                                                                                         | Disable Keys (`.secureflow.json`)                                                                                              |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| **Open Redirect**                      | `SEC_OPEN_REDIRECT` (CWE-601)                                                                                                                                                                                | Express / Node / Next.js, Flask / Django / FastAPI, **Java (Spring MVC, Servlet)**, **Go (`net/http`, Gin, Echo, Fiber)**                                                                                                                                             | `openRedirect: false`, `rules.openRedirect: false`, `disabledRules: ["open-redirect", "SEC_OPEN_REDIRECT"]`                    |
| **Server-Side Request Forgery (SSRF)** | `SEC_SSRF` (CWE-918)                                                                                                                                                                                         | Express / Node (`fetch`, `axios`, `http`, `got`), Flask / Django / FastAPI (`requests`, `httpx`, `urllib`), **Java (Spring `RestTemplate`, `WebClient`, `HttpClient`, `URL.openConnection`)**, **Go (`net/http`, `http.NewRequestWithContext`)**                      | `ssrf: false`, `rules.ssrf: false`, `disabledRules: ["ssrf", "SEC_SSRF"]`                                                      |
| **CORS & Cookie Hardening**            | `SEC_CORS_WILDCARD_CREDENTIALS` (CWE-942), `SEC_CORS_ORIGIN_REFLECTION` (CWE-942), `SEC_COOKIE_MISSING_HTTPONLY` (CWE-1004), `SEC_COOKIE_MISSING_SECURE` (CWE-614), `SEC_COOKIE_MISSING_SAMESITE` (CWE-1275) | Express / Node, Flask / Django / FastAPI, **Java (Spring `CorsRegistry`, `@CrossOrigin`, `ResponseCookie`, Servlet `Cookie`)**, **Go (`net/http`, Gin, Echo, Fiber)**                                                                                                 | `corsCookie: false`, `rules.corsCookie: false`, `disabledRules: ["cors-cookie", "cors", "SEC_CORS_WILDCARD_CREDENTIALS", ...]` |
| **gRPC Transport & Auth**              | `SEC_GRPC_PLAINTEXT_CHANNEL` (CWE-319), `SEC_GRPC_SERVER_NO_TLS` (CWE-319), `SEC_GRPC_NO_AUTH_INTERCEPTOR` (CWE-306)                                                                                         | **Python (`grpc` / `grpcio` / `grpc.aio`)**, **Go (`google.golang.org/grpc`)**, **Java (`io.grpc` / `grpc-java`: `ManagedChannelBuilder`, `NettyChannelBuilder`, `ServerBuilder`, `NettyServerBuilder`, `Grpc`)**, **Node.js / TypeScript (`@grpc/grpc-js`, `grpc`)** | `grpcRulesEnabled: false`, `rules.grpc: false`, `disabledRules: ["grpc", "SEC_GRPC_PLAINTEXT_CHANNEL", ...]`                   |
| **gRPC Transport & Auth**              | `SEC_GRPC_PLAINTEXT_CHANNEL` (CWE-319), `SEC_GRPC_SERVER_NO_TLS` (CWE-319), `SEC_GRPC_NO_AUTH_INTERCEPTOR` (CWE-306)                                                                                        | **Python (`grpc` / `grpcio` / `grpc.aio`)**, **Go (`google.golang.org/grpc`)**, **Java (`io.grpc` / `grpc-java`: `ManagedChannelBuilder`, `NettyChannelBuilder`, `ServerBuilder`, `NettyServerBuilder`, `Grpc`)**, **Node.js / TypeScript (`@grpc/grpc-js`, `grpc`)** | `grpcRulesEnabled: false`, `rules.grpc: false`, `disabledRules: ["grpc", "SEC_GRPC_PLAINTEXT_CHANNEL", ...]`                    |

## Safe Patterns Recognized Without Findings

- **Open Redirect**: Static string literals (`"redirect:/dashboard"`, `http.Redirect(w, r, "/home", http.StatusFound)`), relative single-slash checks (`target.startsWith("/") && !target.startsWith("//")`, `strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//")`), and host allowlists (`ALLOWED_HOSTS.contains(...)`, `allowedHosts[parsed.Host]`).
- **SSRF**: Constant external URLs, host allowlists (`ALLOWED_HOSTS`, `allowedWebhookHosts`), and private/loopback IP guards (`InetAddress.getByName(...).isSiteLocalAddress() / isLoopbackAddress() / isLinkLocalAddress()`, `net.ParseIP(...).IsPrivate() / IsLoopback() / IsLinkLocalUnicast()`).
- **CORS & Cookies**: Explicit trusted origins (`allowedOrigins("https://app.secureflow.dev")`, `AllowOrigins: []string{"https://app.secureflow.dev"}`), origin allowlist validation before echoing `Origin`, and cookies with `HttpOnly`, `Secure`, and `SameSite` (`Lax` or `Strict`) set.

## CLI Reference

Inspect supported rules and examples offline via the SecureFlow CLI:

```bash
secureflow explain --list
secureflow explain SSRF-HTTP-REQUEST
secureflow explain OPEN-REDIRECT
secureflow explain CORS-WILDCARD-WITH-CREDENTIALS
secureflow explain COOKIE-MISSING-SECURITY-FLAGS
```
