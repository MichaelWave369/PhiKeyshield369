# Integration responsibilities (proposed, not deployed)

| Project | Proposed responsibility |
|---|---|
| PhiDote | Advisory intelligence and malicious-input signal |
| PhiOS | OS-level permission boundaries and broker integration |
| PhiKernel | Native isolation primitives, independently verified |
| PhiGenesis | Scoped agent identity and capability checks |
| Agentora | Workload quarantine and lifecycle controls |
| PhiMemory9 | Sensitive-data exclusion and retention |
| ANC | Independent payment authorization and budget constraints |
| Parallax Watchtower | Advisory and security event monitoring |
| City369 | Public deployment and dependency posture |

## Census contract

Use explicit owner-approved repository scope and pin each inspected commit. Inventory manifests, lockfiles, workflow permissions and deployment metadata without reading or transmitting credential values. Record each repository, commit, source, observation time and coverage state. Missing lockfiles, unsupported formats, inaccessible repositories and unknown deployed revisions remain unknown; do not infer exposure from a manifest alone. Separate source dependency findings from live deployment findings. Use current official advisory version ranges, not naive string comparison.

R0.2 must report paginated coverage and skipped records; only remediation PRs reviewed by the owner may change other projects. No provider keys, secrets endpoints, live probing or spending are required. No integrations have been implemented in R0.1.
