# Changelog

## [1.1.0] - 2026-12-25

### Added

- `registerWithExtensions` and `authenticateWithExtensions` browser helpers that pass client extensions such as PRF, credProps or largeBlob to the browser and return the raw extension outputs next to the JSON response.
- `extensionResultsJSON`, which turns extension outputs into JSON that is safe to send to a server.

### Fixed

- `register` and `authenticate` now fill `clientExtensionResults` with what the browser returned instead of always sending an empty object. PRF results are always left out of the JSON, because they are secrets that must stay on the device.
- `isSupported` now returns false outside a secure context, where WebAuthn cannot work.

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
