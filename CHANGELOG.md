# Changelog

## 1.2.2-beta.2 — 2026-12-19

Recognize the exact catalog pair for DAS Standard 1.5.0-beta.4 and preserve the three previous pairs.

## 1.2.1-beta.2 — 2026-12-18

Read the 4.0.0 requirement catalog for DAS Standard 1.5.0-beta.3. Preserve the exact Beta1 and Beta2 catalog pairs and reject mixed editions.

## 1.2.0-beta.2 — 2026-12-17

- Read actual Beta2 module and requirement catalogs through v3; keep independent Beta1 pins.
- Reject unknown editions, mixed catalog bodies and mismatched approved facts.
- Return the selected requirements digest and embed the component VERSION.


## v1.2.0-beta.1 — Unreleased

- Add the DAS Standard 1.5 reference contracts, exact JSON/current-signature
  consumers, shared module resolver, and Linux/HTTP/UI source reference samples.
- Expose the existing HTTP coverage checker through `contracts check-http-coverage
  --probe`, comparing a separate baseline and observed routes without granting authority.
- Embed the component release version in the executable and its generated locks.
  This source candidate has not passed final installed beta acceptance or shipped.
- Harden native evidence profiles, delivery failure/alias semantics, persisted waiver
  policy and truthful software/hardware declarations; see the evidence profile guide.

## v1.0.0 — Historical source baseline

- Established the initial public offline verification, protocol and examples layout.
- Historical compatibility material remains available in Git and named fixtures.
