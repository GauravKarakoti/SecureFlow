# Dashboard Accessibility Audit & Remediation Record

This document records the WCAG 2.1 Level A/AA accessibility audit conducted across SecureFlow's dashboard routes using **`@axe-core/playwright`** (`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`), keyboard-only navigation checks, and `@media (forced-colors: active)` verification.

---

## Audited Routes & Results

All listed routes were audited in both **Light** and **Dark** themes after remediation and confirmed to have **0 critical** and **0 serious** axe violations (`npm run test:a11y`).

| Page / Flow                     | Route                  | Baseline Violations Found (`serious` / `critical`)                                      | Post-Fix Violations (`serious` / `critical`) |
| ------------------------------- | ---------------------- | --------------------------------------------------------------------------------------- | -------------------------------------------- |
| **Mission Control (Overview)**  | `/dashboard`           | `aria-progressbar-name` (1), `color-contrast` (9), `label-content-name-mismatch` (1)    | **0** (Light & Dark)                         |
| **Breach Attempts (Findings)**  | `/dashboard/findings`  | `color-contrast` (14), `label-content-name-mismatch` (3)                                | **0** (Light & Dark)                         |
| **Analytics & Trends**          | `/dashboard/analytics` | `color-contrast` (7), `label-content-name-mismatch` (1)                                 | **0** (Light & Dark)                         |
| **Defense Strategy (Policies)** | `/dashboard/policies`  | `color-contrast` (11), `label-content-name-mismatch` (1)                                | **0** (Light & Dark)                         |
| **Vault Logs (Audit Logs)**     | `/dashboard/audit`     | `button-name` (**2 critical**), `color-contrast` (5), `label-content-name-mismatch` (1) | **0** (Light & Dark)                         |
| **Admin Portal**                | `/admin`               | `aria-prohibited-attr` (1 on loading state), `color-contrast` (9)                       | **0** (Light & Dark)                         |
| **Sign In**                     | `/login`               | Hardcoded `text-background` on primary button, missing `<main>` landmark                | **0**                                        |

---

## Key Issues Fixed

### 1. Heist Theme Contrast Tokens (`src/app/globals.css`)

- Adjusted `--primary`, `--accent`, `--destructive`, `--ring`, `--sidebar-primary`, and `--sidebar-accent-foreground` to **`356 96% 38%`** (with `#ffffff` foreground) in `:root` (Light Mode) and **`356 96% 65%`** (with `0 0% 4%` foreground) in `.dark` (Dark Mode), achieving ≥ 4.5:1 contrast on backgrounds, cards, sidebars, and 10% alpha active navigation tints.
- Added global `:focus-visible` outline styling in `@layer base` so all interactive controls retain clear keyboard focus rings.
- Updated hardcoded dark-only color classes (`text-white`, `text-zinc-400`/`500`/`600`, `bg-black/*`, low-contrast light badges) across dashboard components to theme-aware tokens and light/dark contrast pairs, and removed `opacity-60` from inactive `PolicyCard` containers.

### 2. Skip-to-Content Link, Landmarks & Navigation (`dashboard-client-layout.tsx`, `admin/layout.tsx`, `login/page.tsx`, `dashboard-nav.tsx`)

- Added a keyboard-accessible **Skip to main content** link (`#main-content`) as the first focusable element in `DashboardClientLayout` and `AdminLayout`, targeting `<main id="main-content" tabIndex={-1}>`.
- Wrapped `LoginPage` content in a `<main>` landmark.
- Added `aria-label` to sidebar `<nav>` landmarks (`"Dashboard navigation"` / `"Mobile dashboard navigation"`).
- Upgraded `MobileDrawer` with `inert` + `aria-hidden` when closed, `role="dialog"`, `aria-modal="true"`, `Escape` handling, `Tab` focus trapping, and focus restoration to the menu trigger when closed.
- Converted `NotificationsDropdown` clickable `<div>` items to semantic `<DropdownMenuItem>` controls.

### 3. Labelled Controls, Icon Buttons & WCAG 2.5.3 Label-in-Name

- Added missing accessible names (`aria-label`) on the Audit Logs Action/Decision `<SelectTrigger>` controls (fixing critical `button-name` violations), Audit Search `<Input>`, Policy Effectiveness search `<Input>`, Analytics hotspots repository selector, Triage controls `<SelectTrigger>`s, and Admin audit search `<input>`.
- Aligned accessible names with visible button text (`label-content-name-mismatch`) on the header Command Palette shortcut (`Search / Commands`), `FindingsColumnsMenu`, and `SavedViewsControl`.
- Added `aria-label` to the `OnboardingChecklist` `<Progress>` bar and `role="status"` to loading skeletons carrying `aria-busy` + `aria-label`.

### 4. Modal Focus Trapping & Restoration (`saved-views-control.tsx`)

- Replaced the custom `fixed inset-0` overlay in `SavedViewsControl` with Radix `<Dialog>` + `<DialogTrigger asChild>`, providing `role="dialog"`, `aria-modal="true"`, `Escape` dismissal, keyboard focus trapping, and automatic focus restoration back to the trigger button.

### 5. Severity Text Alternatives & Accessible Charts

- Verified severity is conveyed via explicit text labels and icons (`SeverityBadge` with `role="status"` and contextual `aria-label`) rather than color or emoji alone.
- Added screen-reader semantic `<table>` summaries (`<caption className="sr-only">`, `<thead>`, `<tbody>`) alongside every Recharts chart in Mission Control (`dashboard-client.tsx`) and Analytics (`analytics-client.tsx`).

---

## Automated Verification Coverage (`e2e/dashboard-accessibility.spec.ts`)

- Automated `@axe-core/playwright` scans (`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`) in both Light and Dark themes on all listed pages.
- Skip-to-content link keyboard verification (`Tab` → `Enter` → focus on `#main-content`).
- Recharts accessible region and `<table>` summary verification.
- Keyboard-only core flows:
  1. Sign in (`/login`)
  2. View findings, verify text severity, and trap/restore focus in Save View modal (`/dashboard/findings`)
  3. Toggle a policy switch (`/dashboard/policies`)
- `@media (forced-colors: active)` focus indicator and interactive border checks.
