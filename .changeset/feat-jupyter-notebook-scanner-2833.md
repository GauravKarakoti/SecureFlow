---
"secureflow": minor
---

Parse Jupyter Notebook (`.ipynb`) files to scan code cells, markdown cells, and `text/plain` / stream / error cell outputs for secrets with cell index and line attribution, while skipping image outputs and safely reporting malformed or oversized notebooks as skipped (#2833).
