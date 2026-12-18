# Prevent Unsafe DOM Injection (XSS)

## Why It Matters

Directly injecting untrusted or unsanitized strings into web page DOM elements using `dangerouslySetInnerHTML`, `innerHTML`, `document.write()`, or `eval()` enables Cross-Site Scripting (XSS). Attackers can execute malicious client scripts, steal session cookies, or impersonate users.

## Vulnerable Example

```javascript
// Vulnerable: injecting raw unescaped user string into DOM
function CommentView({ commentHtml }) {
  return <div dangerouslySetInnerHTML={{ __html: commentHtml }} />;
}
```

## How to Fix

Sanitize untrusted HTML with DOMPurify prior to injection, or render user values as standard React JSX text bindings which automatically escape HTML entities.

## Remediated Example

```javascript
// Remediated: sanitized HTML payload
import DOMPurify from "dompurify";

function CommentView({ commentHtml }) {
  const cleanHtml = DOMPurify.sanitize(commentHtml);
  return <div dangerouslySetInnerHTML={{ __html: cleanHtml }} />;
}
```

## Configuration References

- [`.secureflow.yml`](../../.secureflow.yml) - Repository-level YAML configuration.
- [`.secureflow.json`](../../.secureflow.json) - Repository-level JSON configuration.
