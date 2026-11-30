# Changelog

## [1.0.1] - 2026-11-30

### Documentation

- Added module documentation for the server and browser JSR entry points.
- Documented exported APIs, options, responses and credential fields.
- Added examples for registration, authentication and saving the updated signature counter.

## [1.0.0] - 2026-11-28

### Added

- `WebAuthn` class with `registrationOptions`, `verifyRegistration`, `authenticationOptions` and `verifyAuthentication`.
- ES256, ES384, ES512, EdDSA, RS256 and PS256 signatures, verified with Web Crypto. RSA keys shorter than 2048 bits are refused.
- Strict CBOR decoding that refuses indefinite lengths, duplicate map keys, truncated data and deep nesting.
- `register` and `authenticate` browser helpers at `@rabbit-company/webauthn/browser`.
