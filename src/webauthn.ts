/**
 * Create WebAuthn registration and authentication options, then verify the responses.
 *
 * Store the challenge until the corresponding response is verified. Store the
 * credential returned by registration for later authentication checks.
 *
 * @example
 * ```ts
 * import { WebAuthn, type AuthenticationResponseJSON, type RegistrationResponseJSON, type StoredCredential } from "jsr:@rabbit-company/webauthn";
 *
 * const webauthn = new WebAuthn({
 *   rpId: "example.com",
 *   rpName: "Example",
 *   origins: ["https://example.com"],
 * });
 *
 * function beginRegistration(userId: Uint8Array) {
 *   const request = webauthn.registrationOptions({
 *     user: { id: userId, name: "alice" },
 *   });
 *   // Send request.options to the browser and save request.challenge.
 *   return request;
 * }
 *
 * async function finishRegistration(response: RegistrationResponseJSON, challenge: string) {
 *   const credential = await webauthn.verifyRegistration(response, {
 *     challenge,
 *   });
 *   // Store the credential for later authentication.
 *   return credential;
 * }
 *
 * function beginAuthentication(credential: StoredCredential) {
 *   const request = webauthn.authenticationOptions({
 *     allowCredentials: [{ id: credential.id }],
 *   });
 *   // Send request.options to the browser and save request.challenge.
 *   return request;
 * }
 *
 * async function finishAuthentication(
 *   response: AuthenticationResponseJSON,
 *   challenge: string,
 *   credential: StoredCredential,
 * ) {
 *   const result = await webauthn.verifyAuthentication(response, { challenge, credential });
 *   credential.signCount = result.signCount;
 *   // Persist the updated credential.
 *   return result;
 * }
 * ```
 *
 * @module
 */
export { WebAuthn, type AuthenticationOptionsInput, type RegistrationOptionsInput, type WebAuthnOptions } from "./relying-party.ts";
export { WebAuthnError, type WebAuthnErrorCode } from "./errors.ts";
export { algorithms } from "./cose.ts";
export type * from "./types.ts";
