# Changelog

## [1.0.0] - 2026-11-28

### Added

- `WebAuthn` class with `registrationOptions`, `verifyRegistration`, `authenticationOptions` and `verifyAuthentication`.
- ES256, ES384, ES512, EdDSA, RS256 and PS256 signatures, verified with Web Crypto. RSA keys shorter than 2048 bits are refused.
- Strict CBOR decoding that refuses indefinite lengths, duplicate map keys, truncated data and deep nesting.
- `register` and `authenticate` browser helpers at `@rabbit-company/webauthn/browser`.
