# Security Policy

This repository powers the contact API for **guerramanagementgroup.com**.

## Reporting a Vulnerability

- **Email:** security@guerramanagementgroup.com
- **Policy:** <https://www.guerramanagementgroup.com/security-policy>

Please include steps to reproduce and any proof-of-concept. We aim to
**acknowledge reports within 1 business day**.

Do **not** open a public issue for a security report, and do not run
load/spam testing against the live endpoint.

## Notes for contributors

- Secrets (`PROTON_SMTP_USER`, `PROTON_SMTP_PASS`, `TURNSTILE_SECRET`) live only
  in Vercel environment variables — never commit them.
- The endpoint enforces origin allowlisting, body-size caps, field validation,
  and a honeypot. Keep those intact when modifying `api/contact.js`.
