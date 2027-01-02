# Third-Party Security Audits

This directory hosts redacted third-party penetration test reports, independent cryptography/data-plane reviews, and links to remediation commits once fixes are verified and shipped.

## Publication Policy

- Reports are published **after** Critical and High findings are patched and released.
- Sensitive customer identifiers, production host details, and live secrets are redacted.
- Each report lists the exact commit SHA audited, scope, findings severity summary, and remediation commit references.

## Audit History

| Date | Assessor | Scope | Status | Report |
| :--- | :--- | :--- | :--- | :--- |
| _TBD_ | _Independent auditor_ | Public core (`control-plane/`, `client/`); private/out-of-repo `wirebeam-cloud` (`CLOUD_PRO`) scoped separately | Planned pre-GA | _Pending_ |

> **Note:** `wirebeam-cloud` (`CLOUD_PRO`, which includes hosted Pro and operator/admin tooling) is a private/out-of-repo component excluded from this public repository.
