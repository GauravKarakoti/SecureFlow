import type { Metadata } from "next";
import Link from "next/link";
import { ArrowLeft } from "lucide-react";

export const metadata: Metadata = {
  title: "Privacy Policy | SecureFlow",
  description: "How SecureFlow handles the data it processes when scanning pull requests.",
};

export default function PrivacyPolicyPage() {
  return (
    <main className="mx-auto max-w-3xl px-6 py-16">
      <Link
        href="/"
        className="inline-flex items-center gap-2 text-sm text-muted-foreground transition-colors hover:text-foreground"
      >
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        Back to home
      </Link>

      <h1 className="font-headline mt-8 text-3xl font-bold tracking-tight">Privacy Policy</h1>
      <p className="mt-2 text-sm text-muted-foreground">
        This page is a working draft and is pending review before release.
      </p>

      <div className="mt-10 space-y-8 text-muted-foreground">
        <section>
          <h2 className="font-headline text-lg font-semibold text-foreground">What we process</h2>
          <p className="mt-2 leading-relaxed">
            SecureFlow reads the code diff of a pull request in order to scan it for secrets,
            vulnerabilities and misconfigurations. Scan results, including the file path and the
            matched snippet, are stored so they can be displayed on the dashboard and audited later.
          </p>
        </section>

        <section>
          <h2 className="font-headline text-lg font-semibold text-foreground">
            Third-party processing
          </h2>
          <p className="mt-2 leading-relaxed">
            Code diffs are sent to Groq for analysis by a large language model. Repository metadata
            is read from GitHub through a GitHub App installation that you authorise and can revoke
            at any time.
          </p>
        </section>

        <section id="retention">
          <h2 className="font-headline text-lg font-semibold text-foreground">
            Retention &amp; Self-Service Controls
          </h2>
          <p className="mt-2 leading-relaxed">
            Retention windows for findings (default 180 days; code snippets redacted after 90 days),
            webhook events (30 days), scan diagnostics (7 days), and audit logs (365 days) are
            configurable per deployment. Signed-in users can view and export a JSON archive of their
            stored records (<strong>Download my data</strong>) or permanently erase their account
            and anonymize retained audit entries (<strong>Delete my account</strong>) at any time
            under{" "}
            <Link
              href="/dashboard/settings"
              className="text-primary underline-offset-4 hover:underline"
            >
              Dashboard → Settings → Privacy
            </Link>
            . Full storage, masking, and retention details are documented in{" "}
            <Link
              href="https://github.com/GauravKarakoti/SecureFlow/blob/main/docs/data-handling.md"
              target="_blank"
              rel="noopener noreferrer"
              className="text-primary underline-offset-4 hover:underline"
            >
              docs/data-handling.md
            </Link>{" "}
            and{" "}
            <Link
              href="https://github.com/GauravKarakoti/SecureFlow/blob/main/docs/data-retention.md"
              target="_blank"
              rel="noopener noreferrer"
              className="text-primary underline-offset-4 hover:underline"
            >
              docs/data-retention.md
            </Link>
            .
          </p>
        </section>

        <section>
          <h2 className="font-headline text-lg font-semibold text-foreground">Questions</h2>
          <p className="mt-2 leading-relaxed">
            Raise an issue on the{" "}
            <Link
              href="https://github.com/GauravKarakoti/SecureFlow"
              target="_blank"
              rel="noopener noreferrer"
              className="text-primary underline-offset-4 hover:underline"
            >
              project repository
            </Link>{" "}
            for anything not covered here.
          </p>
        </section>
      </div>
    </main>
  );
}
