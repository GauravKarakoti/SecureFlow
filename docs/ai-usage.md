# AI Assistance Log

This log records AI tools used to assist with repository development. Entries describe
the assistance provided, not authorship: contributors remain responsible for reviewing,
testing, and understanding all submitted changes. Record the tool and model when known;
do not guess missing history or identify a model that the tool did not disclose.

Add or update an entry for each merged AI-assisted contribution. Pull requests should
identify the tool(s), the tasks they assisted with, and the relevant code or artifacts.

| Date       | Tool / model                        | Assisted tasks and artifacts                                                                                   | Human review and verification                                                                                    |
| ---------- | ----------------------------------- | -------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| 2026-12-02 | GitHub Copilot (model not recorded) | diagnosed the truncated Next SWC addon and OpenTelemetry v3 incompatibility; assisted with this documentation. | The landing page returned HTTP 200 in local development. Maintainer review of the code change is still required. |
| YYYY-MM-DD | Tool / model (or `None`)            | Task(s) assisted with and relevant files or artifacts.                                                         | Human review and verification performed; include test results or known limitations.                              |

## Third-Party Provenance

The main external services and data sources are listed in the [README credits](../README.md#-ai-assistance--third-party-credits).
The npm dependency manifests are the source of truth for open-source packages. When a
change introduces a dataset or service not already listed there, document its source,
license or terms, and use in the README and the relevant feature documentation.
