# CLI baseline coverage

A baseline update reconciles only files with complete successful scan results. A clean
result is evidence of resolution; an omitted, skipped, binary, ignored, oversized or
unreadable file is not. Existing findings for those files remain unchanged.

`secureflow baseline update [file] --staged` reads Git index content and preserves all
unscanned entries. Worktree changes after staging do not affect that snapshot. A full
update still preserves missing files by default. To intentionally remove deleted paths,
use `--prune-deleted` with a full update; only confirmed ENOENT paths are removed. It
cannot be combined with staged updates. A failed scan is never treated as deletion.

Programmatic callers can pass coverage entries with scanned/skipped/failed/deleted
states. Successful coverage requires corresponding non-skipped results; contradictory
or invalid declarations fail. Skipped/failed coverage takes precedence over success.

Matching requires the same normalized file and rule identity plus the same snippet.
Line moves preserve identity; changing a rule or the snippet does not suppress new
findings. Legacy entries without a rule ID match only the same legacy reason. Version
1 and 1.0.0 files remain readable when required entry fields and snippet hashes validate.
Invalid existing files are not overwritten by update. Limits: 5 MiB and 50,000 entries.

Saving writes an exclusive same-directory temporary file, fsyncs it, and atomically
renames it into place. Failed promotion keeps the previous file and cleans its temporary
file. This is single-writer crash safety, not a multi-process lost-update protocol or a
power-loss durability guarantee for directory metadata.

All validation runs locally; no AI service, API keys or hosted backend is needed.
