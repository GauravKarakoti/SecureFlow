# Block Internal Network Requests (SSRF)

## Why It Matters

Server-Side Request Forgery (SSRF) occurs when an application receives a user-controllable destination URL and makes backend HTTP/network requests without validating the target address. Malicious users can force the server to connect to internal services (localhost, RFC 1918 subnets) or cloud provider metadata endpoints (`169.254.169.254`) to exfiltrate IAM credentials.

## Vulnerable Example

```javascript
// Vulnerable: fetching user-supplied URL directly without IP or host validation
const response = await fetch(req.query.avatarUrl);
const imageBuffer = await response.buffer();
```

## How to Fix

Validate URLs against an allowlist of permitted external schemes and domains, and reject private IP ranges (RFC 1918) and cloud metadata addresses before dispatching requests.

## Remediated Example

```javascript
// Remediated: validate scheme, hostname, and private IP ranges
const targetUrl = new URL(req.query.avatarUrl);
if (targetUrl.protocol !== "https:") {
  throw new Error("Only secure HTTPS URLs are permitted");
}
if (isPrivateOrMetadataIp(targetUrl.hostname)) {
  throw new Error("Access to internal destinations is strictly forbidden");
}
const response = await fetch(targetUrl.href);
```

## Supported Languages & Frameworks

`SEC_SSRF` inspects HTTP client sinks and request sources across:

- **JavaScript / TypeScript** (`fetch`, `axios`, `http.get/request`, `https.get/request`, `got`)
- **Python (Flask / Django / FastAPI)** (`requests`, `httpx`, `urllib.request.urlopen`)
- **Java (Spring / Servlet)** (`RestTemplate.getForObject/getForEntity/postForObject/exchange`, `WebClient.uri()`, `HttpClient.uri()`, `new URL(...).openConnection()/openStream()`)
- **Go (`net/http`, Gin, Echo, Fiber)** (`http.Get`, `http.Post`, `http.Head`, `http.NewRequest`, `http.NewRequestWithContext`, `client.Get/Post/Head`)

### Java (Spring) Example

```java
// Safe: allowlist + private/loopback InetAddress check
URI parsed = URI.create(url);
if (!ALLOWED_HOSTS.contains(parsed.getHost())) {
    throw new IllegalArgumentException("Untrusted host");
}
InetAddress addr = InetAddress.getByName(parsed.getHost());
if (addr.isSiteLocalAddress() || addr.isLoopbackAddress() || addr.isLinkLocalAddress()) {
    throw new SecurityException("Private network address blocked");
}
return restTemplate.getForObject(url, String.class);
```

### Go (`net/http`) Example

```go
// Safe: allowlist + net.ParseIP private range check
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
```

## Configuration References

- [`.secureflow.yml`](../../.secureflow.yml) - Repository-level YAML configuration.
- [`.secureflow.json`](../../.secureflow.json) - Repository-level JSON configuration.
