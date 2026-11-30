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

export function isSupported(): boolean {
	return typeof window !== "undefined" && typeof window.PublicKeyCredential === "function" && typeof navigator.credentials?.create === "function";
}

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
