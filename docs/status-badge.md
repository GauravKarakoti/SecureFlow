# Status Badge

SecureFlow provides status badges that reflect the latest scan results of a repository. Embed a badge in your `README.md` to give contributors and visitors an immediate, accessible view of your project's security posture.

All badges are generated as standard, valid SVG documents designed with accessibility in mind: they use **explicit text as well as color** (along with semantic `role="img"`, `<title>`, and `aria-label` attributes) so that status is fully understandable without color perception.

---

## 1. Generating Badges in GitHub Actions (`action.yml`)

The SecureFlow composite GitHub Action can automatically write an SVG badge file directly during CI/CD workflows.

### Action Options

| Input            | Type      | Default    | Description                                                                                                                                                                                                                    |
| ---------------- | --------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `badge-file`     | `string`  | `""`       | Path where the SVG badge file will be written (e.g., `badge.svg` or `.github/badges/secureflow.svg`). If set, badge generation is enabled.                                                                                     |
| `badge-style`    | `string`  | `"status"` | Content style for the badge:<br>• `status`: shows `passing` or `failed`<br>• `findings`: shows finding counts (e.g., `0 findings`, `3 findings`)<br>• `severity`: shows highest severity (e.g., `passing`, `critical`, `high`) |
| `generate-badge` | `boolean` | `"false"`  | Convenient flag to enable badge generation (defaults output to `secureflow-badge.svg` if `badge-file` is omitted).                                                                                                             |

### Action Outputs

| Output       | Description                                   |
| ------------ | --------------------------------------------- |
| `badge-file` | Path to the generated SVG badge file on disk. |

---

## 2. Hosting and Embedding in your README

Here are two simple, popular ways to host the generated SVG badge and embed it in your `README.md`.

### Method 1: Commit the Badge to the Repository

You can configure your GitHub Actions workflow to commit the generated badge file directly back to your repository (e.g. in `.github/badges/`), and then reference it using GitHub's raw content URL.

#### Working Workflow Example (`.github/workflows/security.yml`):

```yaml
name: Security Scan

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: write # Required to commit the badge back to the repo
      pull-requests: write
    steps:
      - name: Checkout Code
        uses: actions/checkout@v4

      - name: Run SecureFlow Scan and Generate Badge
        uses: GauravKarakoti/SecureFlow@main
        with:
          badge-file: .github/badges/secureflow.svg
          badge-style: findings # or "status" / "severity"
          fail-threshold: high

      - name: Commit and Push Status Badge
        if: github.event_name == 'push' && github.ref == 'refs/heads/main'
        run: |
          git config --global user.name "github-actions[bot]"
          git config --global user.email "github-actions[bot]@users.noreply.github.com"
          git add .github/badges/secureflow.svg
          git commit -m "chore: update SecureFlow status badge [skip ci]" || echo "No badge changes to commit"
          git push
```

#### README Embed Markdown:

```markdown
[![SecureFlow Security](https://raw.githubusercontent.com/OWNER/REPO/main/.github/badges/secureflow.svg)](https://github.com/OWNER/REPO/actions)
```

_(Replace `OWNER/REPO` with your repository name, e.g. `acme-corp/web-app`)_.

---

### Method 2: Host via GitHub Pages

If your repository uses GitHub Pages, you can publish the badge along with your static site or documentation, making it accessible via a fast, CDN-cached URL.

#### Working Workflow Example (`.github/workflows/security.yml`):

```yaml
name: Security Scan & Badge Deployment

on:
  push:
    branches: [main]

permissions:
  contents: read
  pages: write
  id-token: write

jobs:
  scan-and-deploy:
    runs-on: ubuntu-latest
    environment:
      name: github-pages
      url: ${{ steps.deployment.outputs.page_url }}
    steps:
      - name: Checkout Code
        uses: actions/checkout@v4

      - name: Create Pages Directory
        run: mkdir -p _site

      - name: Run SecureFlow Scan and Generate Badge
        uses: GauravKarakoti/SecureFlow@main
        with:
          badge-file: _site/secureflow-badge.svg
          badge-style: severity
          fail-threshold: high

      - name: Upload Pages Artifact
        uses: actions/upload-pages-artifact@v3
        with:
          path: _site

      - name: Deploy to GitHub Pages
        id: deployment
        uses: actions/deploy-pages@v4
```

#### README Embed Markdown:

```markdown
[![SecureFlow Security](https://OWNER.github.io/REPO/secureflow-badge.svg)](https://github.com/OWNER/REPO/actions)
```

---

## 3. Live Server API Endpoint

SecureFlow can also serve a dynamic SVG badge directly from your hosted instance via the public API route.

### Markdown snippet

```markdown
![SecureFlow](https://your-secureflow-instance.com/api/badge/OWNER/REPO)
```

### Badge states & colors

| State / Severity                  | Color                       | Meaning                                                  |
| --------------------------------- | --------------------------- | -------------------------------------------------------- |
| **passing** / `0 findings`        | Green (`#4c1`)              | Scan passed with no policy violations.                   |
| **review required** / `MEDIUM`    | Yellow (`#dfb317`)          | Findings need manual review before merging.              |
| **blocked** / `HIGH` / `CRITICAL` | Red (`#e05d44` / `#cb2431`) | High or critical findings are blocking the quality gate. |
| **error**                         | Red (`#e05d44`)             | Scan execution encountered an error.                     |
| **unknown**                       | Grey (`#9f9f9f`)            | No scan records found, or public badge is disabled.      |

### Enabling the live API badge

1. Navigate to **Integrations & Settings** in the SecureFlow dashboard (`/dashboard/settings`).
2. Scroll to the **Repository Status Badges** section.
3. Toggle **Public Badge** to enabled for the desired repository.
4. Copy the Markdown snippet and embed it in your `README.md`.

### API Specification

```
GET /api/badge/:owner/:repo
```

- **Response:** `image/svg+xml`
- **Cache:** `public, max-age=300, s-maxage=300`
- **Rate limit:** Standard tier (120 req/min per IP)
- **Auth:** None required (public endpoint)
