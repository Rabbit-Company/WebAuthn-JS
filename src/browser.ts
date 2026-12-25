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
 * Extensions such as PRF or credProps go through `registerWithExtensions` and
 * `authenticateWithExtensions`, which also return the raw extension outputs.
 * PRF outputs are secrets, so they are never put in the JSON response.
 *
 * @example
 * ```ts
 * import { authenticateWithExtensions } from "jsr:@rabbit-company/webauthn/browser";
 *
 * const salt = crypto.getRandomValues(new Uint8Array(32));
 * const { response, extensions } = await authenticateWithExtensions(options, { prf: { eval: { first: salt } } });
 * const secret = extensions.prf?.results?.first; // Stays on this device.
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

/** Check whether this browser supports WebAuthn on the current page, which needs a secure context such as https. */
export function isSupported(): boolean {
	return (
		typeof window !== "undefined" &&
		window.isSecureContext !== false &&
		typeof window.PublicKeyCredential === "function" &&
		typeof navigator.credentials?.create === "function"
	);
}

/** Extension outputs returned by the browser, with binary values kept as `ArrayBuffer`. */
export type ExtensionOutputs = AuthenticationExtensionsClientOutputs & Record<string, unknown>;

function jsonSafe(value: unknown, depth = 0): unknown {
	if (depth > 8) return undefined;
	if (value instanceof ArrayBuffer) return toBase64Url(value);
	if (ArrayBuffer.isView(value)) return toBase64Url(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
	if (Array.isArray(value)) return value.map((item) => jsonSafe(item, depth + 1));
	if (value && typeof value === "object") {
		return Object.fromEntries(
			Object.entries(value)
				.map(([key, item]) => [key, jsonSafe(item, depth + 1)] as const)
				.filter(([, item]) => item !== undefined),
		);
	}
	return value;
}

/** Turn extension outputs into JSON that is safe to send to a server. PRF results are left out because they are secrets. */
export function extensionResultsJSON(outputs: ExtensionOutputs): Record<string, unknown> {
	const { prf, ...rest } = outputs as ExtensionOutputs & { prf?: { enabled?: boolean; results?: unknown } };
	const safe = jsonSafe(rest) as Record<string, unknown>;
	if (prf && typeof prf === "object" && typeof prf.enabled === "boolean") safe.prf = { enabled: prf.enabled };
	return safe;
}

function outputsOf(credential: PublicKeyCredential): ExtensionOutputs {
	try {
		return (typeof credential.getClientExtensionResults === "function" ? credential.getClientExtensionResults() : {}) as ExtensionOutputs;
	} catch {
		return {} as ExtensionOutputs;
	}
}

/**
 * Create a credential with the browser WebAuthn API.
 *
 * @param options Registration options returned by `WebAuthn.registrationOptions`.
 * @param signal An optional signal to cancel the browser request.
 * @returns A JSON response to pass to `WebAuthn.verifyRegistration`.
 */
export async function register(options: CreationOptionsJSON, signal?: AbortSignal): Promise<RegistrationResponseJSON> {
	return (await registerWithExtensions(options, undefined, signal)).response;
}

/**
 * Create a credential and request client extensions such as PRF or credProps.
 *
 * The JSON response can be sent to the server as it is. Its `clientExtensionResults`
 * leave out PRF results, which are only returned in `extensions`.
 *
 * @param options Registration options returned by `WebAuthn.registrationOptions`.
 * @param extensions Extension inputs passed to the browser unchanged, for example `{ prf: { eval: { first: salt } } }`.
 * @param signal An optional signal to cancel the browser request.
 * @returns The JSON response for `WebAuthn.verifyRegistration` and the raw extension outputs.
 */
export async function registerWithExtensions(
	options: CreationOptionsJSON,
	extensions?: AuthenticationExtensionsClientInputs,
	signal?: AbortSignal,
): Promise<{ response: RegistrationResponseJSON; extensions: ExtensionOutputs }> {
	const credential = (await navigator.credentials.create({
		publicKey: {
			...options,
			challenge: buffer(options.challenge),
			user: { ...options.user, id: buffer(options.user.id) },
			excludeCredentials: descriptors(options.excludeCredentials),
			...(extensions ? { extensions } : {}),
		},
		...(signal ? { signal } : {}),
	})) as PublicKeyCredential | null;

	if (!credential) throw new DOMException("No credential was created.", "NotAllowedError");

	const response = credential.response as AuthenticatorAttestationResponse;
	const outputs = outputsOf(credential);

	return {
		response: {
			id: credential.id,
			rawId: toBase64Url(credential.rawId),
			type: "public-key",
			response: {
				clientDataJSON: toBase64Url(response.clientDataJSON),
				attestationObject: toBase64Url(response.attestationObject),
				transports: typeof response.getTransports === "function" ? response.getTransports() : [],
			},
			authenticatorAttachment: credential.authenticatorAttachment ?? null,
			clientExtensionResults: extensionResultsJSON(outputs),
		},
		extensions: outputs,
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
	return (await authenticateWithExtensions(options, undefined, signal)).response;
}

/**
 * Request an assertion and client extensions such as PRF.
 *
 * The JSON response can be sent to the server as it is. Its `clientExtensionResults`
 * leave out PRF results, which are only returned in `extensions`.
 *
 * @param options Authentication options returned by `WebAuthn.authenticationOptions`.
 * @param extensions Extension inputs passed to the browser unchanged, for example `{ prf: { eval: { first: salt } } }`.
 * @param signal An optional signal to cancel the browser request.
 * @returns The JSON response for `WebAuthn.verifyAuthentication` and the raw extension outputs.
 */
export async function authenticateWithExtensions(
	options: RequestOptionsJSON,
	extensions?: AuthenticationExtensionsClientInputs,
	signal?: AbortSignal,
): Promise<{ response: AuthenticationResponseJSON; extensions: ExtensionOutputs }> {
	const credential = (await navigator.credentials.get({
		publicKey: {
			...options,
			challenge: buffer(options.challenge),
			allowCredentials: descriptors(options.allowCredentials),
			...(extensions ? { extensions } : {}),
		},
		...(signal ? { signal } : {}),
	})) as PublicKeyCredential | null;

	if (!credential) throw new DOMException("No credential was used.", "NotAllowedError");

	const response = credential.response as AuthenticatorAssertionResponse;
	const outputs = outputsOf(credential);

	return {
		response: {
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
			clientExtensionResults: extensionResultsJSON(outputs),
		},
		extensions: outputs,
	};
}
