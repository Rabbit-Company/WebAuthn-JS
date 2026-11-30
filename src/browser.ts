/**
 * Use the browser WebAuthn API to create or use a credential.
 *
 * The functions accept JSON options from the server and return JSON responses
 * that can be sent back for verification.
 *
 * @example
 * ```ts
 * import { register, authenticate } from "jsr:@rabbit-company/webauthn/browser";
 * import type { CreationOptionsJSON, RequestOptionsJSON } from "jsr:@rabbit-company/webauthn";
 *
 * async function createCredential(options: CreationOptionsJSON) {
 *   const response = await register(options);
 *   await fetch("/register/verify", {
 *     method: "POST",
 *     headers: { "content-type": "application/json" },
 *     body: JSON.stringify(response),
 *   });
 * }
 *
 * async function useCredential(options: RequestOptionsJSON) {
 *   const response = await authenticate(options);
 *   await fetch("/authenticate/verify", {
 *     method: "POST",
 *     headers: { "content-type": "application/json" },
 *     body: JSON.stringify(response),
 *   });
 * }
 * ```
 *
 * @module
 */
import { fromBase64Url, toBase64Url } from "./base64url.ts";
import type { AuthenticationResponseJSON, CreationOptionsJSON, CredentialDescriptorJSON, RegistrationResponseJSON, RequestOptionsJSON } from "./types.ts";

function buffer(value: string): ArrayBuffer {
	return fromBase64Url(value).slice().buffer;
}

function descriptors(list: CredentialDescriptorJSON[]): PublicKeyCredentialDescriptor[] {
	return list.map((credential) => ({
		type: "public-key",
		id: buffer(credential.id),
		...(credential.transports ? { transports: credential.transports as AuthenticatorTransport[] } : {}),
	}));
}

/** Check whether this browser supports creating WebAuthn credentials. */
export function isSupported(): boolean {
	return typeof window !== "undefined" && typeof window.PublicKeyCredential === "function" && typeof navigator.credentials?.create === "function";
}

/**
 * Create a credential with the browser WebAuthn API.
 *
 * @param options Registration options returned by `WebAuthn.registrationOptions`.
 * @param signal An optional signal to cancel the browser request.
 * @returns A JSON response to pass to `WebAuthn.verifyRegistration`.
 */
export async function register(options: CreationOptionsJSON, signal?: AbortSignal): Promise<RegistrationResponseJSON> {
	const credential = (await navigator.credentials.create({
		publicKey: {
			...options,
			challenge: buffer(options.challenge),
			user: { ...options.user, id: buffer(options.user.id) },
			excludeCredentials: descriptors(options.excludeCredentials),
		},
		...(signal ? { signal } : {}),
	})) as PublicKeyCredential | null;

	if (!credential) throw new DOMException("No credential was created.", "NotAllowedError");

	const response = credential.response as AuthenticatorAttestationResponse;

	return {
		id: credential.id,
		rawId: toBase64Url(credential.rawId),
		type: "public-key",
		response: {
			clientDataJSON: toBase64Url(response.clientDataJSON),
			attestationObject: toBase64Url(response.attestationObject),
			transports: typeof response.getTransports === "function" ? response.getTransports() : [],
		},
		authenticatorAttachment: credential.authenticatorAttachment ?? null,
		clientExtensionResults: {},
	};
}

/**
 * Request an assertion with the browser WebAuthn API.
 *
 * @param options Authentication options returned by `WebAuthn.authenticationOptions`.
 * @param signal An optional signal to cancel the browser request.
 * @returns A JSON response to pass to `WebAuthn.verifyAuthentication`.
 */
export async function authenticate(options: RequestOptionsJSON, signal?: AbortSignal): Promise<AuthenticationResponseJSON> {
	const credential = (await navigator.credentials.get({
		publicKey: { ...options, challenge: buffer(options.challenge), allowCredentials: descriptors(options.allowCredentials) },
		...(signal ? { signal } : {}),
	})) as PublicKeyCredential | null;

	if (!credential) throw new DOMException("No credential was used.", "NotAllowedError");

	const response = credential.response as AuthenticatorAssertionResponse;

	return {
		id: credential.id,
		rawId: toBase64Url(credential.rawId),
		type: "public-key",
		response: {
			clientDataJSON: toBase64Url(response.clientDataJSON),
			authenticatorData: toBase64Url(response.authenticatorData),
			signature: toBase64Url(response.signature),
			userHandle: response.userHandle ? toBase64Url(response.userHandle) : null,
		},
		authenticatorAttachment: credential.authenticatorAttachment ?? null,
		clientExtensionResults: {},
	};
}
