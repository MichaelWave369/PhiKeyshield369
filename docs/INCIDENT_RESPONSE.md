# Suspected credential compromise

1. Isolate affected workloads and preserve relevant logs through approved channels. Do not publish raw logs or secret values.
2. Revoke exposed identities and sessions through provider controls; rotate affected downstream secrets from a trusted environment.
3. Review provider billing, audit records, CI activity, privileged changes and persistence indicators. Escalate financial exposure.
4. Rebuild from trusted patched artifacts; validate exact deployed revisions and remove unauthorized persistence.
5. Restore scoped identities, least privilege, egress restrictions and budget limits. Independently confirm revocation and monitor recovery.

Do not test suspected stolen credentials. Patching alone is not sufficient after a suspected compromise. Actual incident response requires an authorized operator and provider-specific procedures. R0.1 performs none of these actions automatically.
