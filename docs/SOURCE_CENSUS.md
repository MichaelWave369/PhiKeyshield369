# R0.2 source census

Run against owner-authorized local Git clones only, with an explicit JSON scope:

    {"schema":1,"repositories":[{"id":"owner/repo","path":"/local/clone","commit":"FULL_COMMIT_SHA"}]}

    python -m keyshield.census scope.json

Use a real full commit SHA in place of the placeholder. Keep scope files and reports private until reviewed. Repository identifiers and commit SHAs are included in output; absolute paths, file content, package URLs and arbitrary dependency names are not.

The collector uses local read-only Git object commands; it does not clone, install packages, execute repository code, access provider APIs or read working-tree files. It examines committed tree metadata and only regular npm package-lock.json v2/v3 blobs for package identities and versions. It reports other lock formats, missing lockfiles (conservative per-directory check, including monorepo false positives), submodules, unsupported lock evidence and framework entries as requiring review. Workflow files are counted, never parsed; permissions remain unreviewed. Repository-wide Git output is capped after capture, with per-command timeouts; individual lock blob sizes are checked before reading. Use trusted local Git installations and clones.

## Advisory snapshot

- [React CVE-2025-55182, December 3 2025](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components): react-server-dom-webpack, -parcel, -turbopack versions 19.0.0, 19.1.0, 19.1.1, 19.2.0.
- [React follow-up advisory, updated January 26 2026](https://react.dev/blog/2025/12/11/denial-of-service-and-source-code-exposure-in-react-server-components): listed versions 19.0.0–19.0.3, 19.1.0–19.1.4, 19.2.0–19.2.3. This is a historical, bounded snapshot, not a current comprehensive vulnerability feed.

Exact stable versions only; prereleases and links require review. Framework-specific bundled dependencies (including Next.js) require separate advisory review; no framework clearance is inferred. Alias recognition uses lockfile package name where available. Malformed or incomplete lockfiles cannot be reliably proven complete. No live deployment revision or exposure is assessed. A source match is not proof of compromise. No listed match is not a security pass.

## Coverage and exit codes

Every unique explicitly requested repository is retained, including unavailable repositories. Exit 0 means only that each record has no listed match under the limited supported snapshot; exit 1 means at least one other status; exit 2 is malformed scope. The report always sets deployment clearance false and workflow permission review unknown. Do not map this result automatically to the R0.1 dependency-review pass.

The caller must paginate the authorized repository inventory separately; this tool does not enumerate GitHub accounts or claim full fleet coverage. R0.3 will add provenance and coverage reconciliation. No production repository has been scanned by this release's test suite.
