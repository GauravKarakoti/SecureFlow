import { describe, it, expect } from "vitest";
import { sanitizeHttpsUrl, sanitizeModelCommentMarkdown } from "./sanitize-comment-markdown";

describe("sanitizeModelCommentMarkdown (#2587)", () => {
  it("disarms @user and @org/team mentions with a zero-width break without mangling emails", () => {
    const input =
      "Ask @alice or @acme/security-team (and @dependabot[bot]), not support@example.com.";
    const output = sanitizeModelCommentMarkdown(input);

    expect(output).toContain("@\u200Balice");
    expect(output).toContain("@\u200Bacme/security-team");
    expect(output).toContain("@\u200Bdependabot[bot]");
    expect(output).not.toContain("@alice");
    expect(output).not.toContain("@acme/security-team");
    expect(output).not.toContain("@dependabot[bot]");
    expect(output).toContain("support@example.com");
  });

  it("drops raw HTML tags, scripts, comments, and layout-breaking closing tags", () => {
    const input = [
      "Avoid echoing raw input <!-- hidden --> directly.",
      "<script>alert('xss')</script>",
      "Broken image: <img src=x onerror=alert(1)>",
      "Closing layout: </details><b>bold</b><iframe src='https://evil.test'>bad</iframe>",
      "Unclosed fragment: <svg onload=alert(1)",
    ].join("\n");

    const output = sanitizeModelCommentMarkdown(input);

    expect(output).not.toContain("<!--");
    expect(output).not.toContain("<script");
    expect(output).not.toContain("alert('xss')");
    expect(output).not.toContain("<img");
    expect(output).not.toContain("</details>");
    expect(output).not.toContain("<b>");
    expect(output).not.toContain("<iframe");
    expect(output).not.toContain("<svg");
    expect(output).toContain("Closing layout: bold");
    expect(output).toContain("&lt;svg onload=alert(1)");
  });

  it("allows https links while removing javascript:, data:, vbscript:, and http: links", () => {
    const input = [
      "Read [OWASP Guide](https://owasp.org/Top10).",
      "Do not click [exploit](javascript:alert(1)).",
      "Obfuscated [tabbed](java\tscript:alert(1)).",
      "Data URI [payload](data:text/html,<script>alert(1)</script>).",
      "Plain insecure [site](http://insecure.example.com/login).",
      "Bare javascript:alert(document.cookie) and bare http://evil.test/steal.",
      "Autolink <https://docs.secureflow.dev/security> vs <http://bad.example.com>.",
    ].join("\n");

    const output = sanitizeModelCommentMarkdown(input);

    expect(output).toContain("[OWASP Guide](https://owasp.org/Top10)");
    expect(output).toContain("https://docs.secureflow.dev/security");
    expect(output).toContain("Do not click exploit.");
    expect(output).toContain("Obfuscated tabbed.");
    expect(output).toContain("Data URI payload.");
    expect(output).toContain("Plain insecure site.");
    expect(output).not.toMatch(/javascript:/i);
    expect(output).not.toMatch(/data:text\/html/i);
    expect(output).not.toContain("http://");
    expect(output).not.toContain("<script>");
  });

  it("drops non-https reference-style links", () => {
    const input = "Check [ref link][1]\n\n[1]: javascript:alert(1)\n[2]: https://example.com";
    const output = sanitizeModelCommentMarkdown(input);

    expect(output).not.toContain("javascript:");
    expect(output).toContain("[2]: https://example.com");
  });

  it("preserves normal markdown such as lists, bold text, inline code, and fenced code blocks", () => {
    const input = [
      "Apply the following remediation steps:",
      "",
      "- Replace `eval(userInput)` with safe parsing like `JSON.parse(raw)`",
      "- Keep `@octokit/rest` imports and `<Component />` inline code untouched",
      "- **Verify** environment configuration",
      "",
      "```ts",
      "// Fenced code preserves @decorator and <div> literally inside code block",
      "const safe = true;",
      "```",
    ].join("\n");

    const output = sanitizeModelCommentMarkdown(input);

    expect(output).toBe(input);
  });

  it("validates https URLs strictly in sanitizeHttpsUrl", () => {
    expect(sanitizeHttpsUrl("https://example.com/path?a=1")).toBe("https://example.com/path?a=1");
    expect(sanitizeHttpsUrl("http://example.com")).toBeNull();
    expect(sanitizeHttpsUrl("javascript:alert(1)")).toBeNull();
    expect(sanitizeHttpsUrl("java\nscript:alert(1)")).toBeNull();
    expect(sanitizeHttpsUrl("//evil.com/path")).toBeNull();
    expect(sanitizeHttpsUrl(null)).toBeNull();
  });
});
