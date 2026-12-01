# Repository Security Grade (A–F)

SecureFlow assigns every connected repository a deterministic letter grade from **A** to **F** (or **N/A** if the repository has never been scanned) so teams can compare security posture at a glance and prioritize the riskiest repositories.

## How the Grade Is Calculated

The grade is computed from **open findings** (deduplicated by fingerprint per repository; findings marked `RESOLVED`, `DISMISSED`, `FALSE_POSITIVE`, or `IGNORED` are excluded), weighted by both **severity** and **age**:

```text
penalty(finding) = severityWeight × ageMultiplier
totalDeductions  = sum(penalty(finding) for each open finding)
score            = clamp(0, 100, round(100 - totalDeductions))
```

The calculation is pure and deterministic: given the same open findings and reference timestamp, it always produces the exact same score and grade.

### 1. Severity Base Weights

| Severity   | Base Penalty |
| ---------- | ------------ |
| `CRITICAL` | 25 points    |
| `HIGH`     | 10 points    |
| `MEDIUM`   | 4 points     |
| `LOW`      | 1 point      |
| `INFO`     | 0 points     |

### 2. Age Multipliers

Unresolved findings accumulate risk over time, so older open findings carry a higher weight:

| Finding Age  | Multiplier |
| ------------ | ---------- |
| `< 7 days`   | `1.0x`     |
| `7–29 days`  | `1.25x`    |
| `30–89 days` | `1.5x`     |
| `90+ days`   | `2.0x`     |

### 3. Grade Thresholds

| Grade   | Score Range | Risk Label    |
| ------- | ----------- | ------------- |
| **A**   | `90 – 100`  | Low Risk      |
| **B**   | `80 – 89`   | Guarded       |
| **C**   | `70 – 79`   | Moderate Risk |
| **D**   | `60 – 69`   | High Risk     |
| **F**   | `0 – 59`    | Critical Risk |
| **N/A** | Unscanned   | Never Scanned |

## Worked Examples

- **Clean scanned repository (0 open findings):** `100 - 0 = 100` → **Grade A (Low Risk)**
- **1 High finding opened 2 days ago:** `100 - (10 × 1.0) = 90` → **Grade A (Low Risk)**
- **1 High finding open for 95 days:** `100 - (10 × 2.0) = 80` → **Grade B (Guarded)**
- **1 Critical finding open for 95 days:** `100 - (25 × 2.0) = 50` → **Grade F (Critical Risk)**
- **Repository with no completed scans:** **N/A (Never Scanned)**

## Recalculation & Accessibility

- **Automatic recalculation:** Repository grades are recalculated automatically after every completed scan (PR scans, baseline scans, and background worker scans).
- **Accessible display:** Grade badges on the Repository List (`/dashboard/repositories`) and Repository Page (`/dashboard/repositories/[id]`) display the explicit letter grade, risk label, semantic icon, and an interactive breakdown tooltip—never relying on color alone.
