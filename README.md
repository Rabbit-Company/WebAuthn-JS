# WebAuthn-JS

WebAuthn registration and authentication for servers and browsers, with no dependencies.

The server side checks everything a relying party has to check: the challenge, the origin, the relying party, user presence and verification, the signature and the signature counter. Supported algorithms are ES256, ES384, ES512, EdDSA (Ed25519), RS256 and PS256. Attestation is not requested or checked, so users can not be tracked by the model of their security key.

## Installation

```bash
bun add @rabbit-company/webauthn
```

## Server

```ts
import { WebAuthn } from "@rabbit-company/webauthn";

const webauthn = new WebAuthn({ rpId: "example.com", rpName: "Example", origins: ["https://example.com"] });

// Registration
const { options, challenge } = webauthn.registrationOptions({ user: { id: userIdBytes, name: "alice" } });
// Send options to the browser and keep the challenge for this user.
const credential = await webauthn.verifyRegistration(responseFromBrowser, { challenge });
// Store credential.id, credential.publicKey and credential.signCount.

// Authentication
const request = webauthn.authenticationOptions({ allowCredentials: [{ id: credential.id }] });
const result = await webauthn.verifyAuthentication(responseFromBrowser, { challenge: request.challenge, credential: stored });
// Store result.signCount.
```

Every failure throws a `WebAuthnError` with a `code` such as `challenge-mismatch`, `origin-mismatch`, `invalid-signature` or `counter-regressed`.

## Browser

```ts
import { authenticate, register } from "@rabbit-company/webauthn/browser";

const registration = await register(optionsFromServer);
const assertion = await authenticate(requestOptionsFromServer);
```

Both functions take the JSON options the server created and return JSON that can be sent back as it is.

### Extensions

`registerWithExtensions` and `authenticateWithExtensions` pass client extensions to the browser and return the raw outputs next to the JSON response. Use them for PRF, for example to derive an encryption key from a passkey.

```ts
import { authenticateWithExtensions } from "@rabbit-company/webauthn/browser";

const salt = crypto.getRandomValues(new Uint8Array(32));
const { response, extensions } = await authenticateWithExtensions(requestOptionsFromServer, { prf: { eval: { first: salt } } });
const secret = extensions.prf?.results?.first;
```

The JSON response still goes to the server as it is. Its `clientExtensionResults` never contain PRF results, so the secret stays on the device. `isSupported()` tells whether the current page can use WebAuthn at all, which needs https or `localhost`.

## Demo

[webauthn.rabbit-company.com](https://webauthn.rabbit-company.com) registers a passkey or security key and signs in with it, and lists every check the library makes. The page runs the server side in the browser for the demo. In a real app, create challenges and verify responses on your server.

To build it yourself, run `bun run build:website` and serve `examples/website/dist`. On Cloudflare Pages use the build command `bun install && bun run build:website` and the output directory `examples/website/dist`. WebAuthn needs https, or `localhost` while developing.
