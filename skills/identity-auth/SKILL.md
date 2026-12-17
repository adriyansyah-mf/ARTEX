---
name: identity-auth
description: "Invoke this skill when the task is authorized testing of authentication and identity: login, registration, password reset, MFA, session management, SSO with OAuth 2.0 / OpenID Connect or SAML, JWT handling, and account linking. Finds logic flaws that let one user act as another, with two accounts proving every boundary."
---

# Authentication & Identity Testing

Under an **authorized** engagement, test how the target proves who a user is and keeps that proof. Most real impact here is logic, not injection: a reset token that is not bound to the account, an `id_token` audience nobody checks, a session that survives logout. The standing finding quality gates apply, and an identity finding exists only when a second, operator-provided test account (or a clearly controlled one you registered) proves the boundary was crossed.

## Boundaries

- Use only test accounts the operator provided or that you registered in scope. Never target real users' accounts, even to "check if they exist", beyond what step 2 allows.
- Password guessing, credential stuffing, spraying and MFA code brute force need explicit operator approval, a stated lockout policy and a rate limit. Without approval, test rate limiting with at most a handful of requests against your own test account.
- Do not change another account's state. Prove takeover against your second test account only.
- Never print tokens, session cookies or reset links in full in reports or knowledge base notes; truncate them.

## Method

1. **Map the identity surface.** Login, registration, reset, email change, MFA enrolment and challenge, remember-me, logout, SSO entry points (`/authorize`, `/.well-known/openid-configuration`, SAML ACS and metadata), API token issuance, account linking, invite flows. Record which cookies and headers carry identity, and their flags (Secure, HttpOnly, SameSite, Domain, Path, lifetime).
2. **Enumeration and rate limiting.** Compare responses (status, body, timing, length) for an existing test account versus a random name on login, registration and reset. Report enumeration only with the observed difference. Check whether limits are per account, per IP, or bypassable through headers that the target trusts (this overlaps with the api-security skill).
3. **Password reset and email change.** Token entropy and lifetime, single use, binding to the account (use account A's token on account B), Host header or `X-Forwarded-Host` influencing the reset link, token leakage through Referer or third-party scripts, email change without re-authentication, reset not invalidating existing sessions.
4. **MFA.** Whether the second factor is enforced server side on every path (API, mobile endpoints, legacy login, SSO return), whether the step can be skipped by requesting the post-MFA page, whether backup codes and remember-device tokens are bound to the account, and response manipulation of the MFA verdict.
5. **Sessions.** Fixation (session id before and after login), rotation on privilege change, logout and password change invalidating server-side state, concurrent sessions, JWT expiry actually enforced.
6. **JWT.** Algorithm handling (`none`, HS/RS confusion), `kid`/`jku`/`x5u` header trust, signature actually verified, claims (`aud`, `iss`, `exp`, `nbf`) checked, weak HMAC secret (offline check against a small known-weak list only with approval). Use a token from your own account and change only your own identity claims.
7. **OAuth 2.0 / OIDC.** `redirect_uri` validation (path, subdomain, parameter pollution), `state` and PKCE enforced, implicit flow tokens in fragments leaking, authorization code reuse, `id_token` audience and nonce validation by the client, account linking on unverified email, scope upgrade, client secret exposed in a public client.
8. **SAML.** Signature required and covering the assertion actually used, XML signature wrapping, assertion replay (`NotOnOrAfter`, `InResponseTo`), audience restriction, comment-injection in NameID. Use a SAML response issued to your own test account.
9. **Authorization after authentication.** Hand off role and object-level checks to the api-security skill; here confirm only that identity is established correctly.

## Evidence

Request and response pairs for both accounts, the exact parameter or token change, and a negative control showing the server rejects the change when it should. Map to CWE (287, 307, 384, 613, 640, 345, 347) with `knowledge_lookup`.

## Lessons

Save generalized flaws and framework-specific behaviours (for example how a given identity provider library validates `aud`) with `knowledge_base_write`, never tokens or account names.
