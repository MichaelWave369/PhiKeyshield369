# Threat model — React2Keys class of incidents

Reference: [React advisory CVE-2025-55182](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components). Consult the latest official advisory and deployment-specific dependency evidence before declaring remediation complete. Campaign context: [CloudSEK React2Keys](https://www.cloudsek.com/blog/react2keys-react2shell-ai-powered-credential-theft).

Assume a public workload can be compromised. Protect provider identities, deployment credentials, CI tokens, memory, payment authority, and the security control plane. Treat unknown evidence as unknown, never as clean.

| Boundary | Required defense |
|---|---|
| Public application | Current advisory-based dependency checks and verified deployed revisions |
| Workload to credentials | Brokered, scoped access; no shared master keys |
| Workload to network | Explicit outbound policy and independently enforced restrictions |
| Agent to compute | Provider-side spending/rate limits and independent monitoring |
| Agent to persistence | Restricted write authority, isolated memory, redacted logging |
| Control plane | Independent identity, append-only or externally protected evidence, revocation |
| Financial authority | Independent authorization, limits and emergency suspension |

R0.1 models nine controls; it cannot enforce them. Self-reported metadata is untrusted until independently corroborated. The broker must not become a universal credential oracle or single unrestricted trust root. No offensive validation against live services or actual secrets is in scope. Synthetic isolated exercises only.
