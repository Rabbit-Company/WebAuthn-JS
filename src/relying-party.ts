import { parseAuthenticatorData } from "./authenticator-data.ts";
import { concatBytes, equalBytes, fromBase64Url, plain, toBase64Url } from "./base64url.ts";
import { decodeCbor } from "./cbor.ts";
import { algorithms, importPublicKey } from "./cose.ts";
import { WebAuthnError } from "./errors.ts";
import type {
	Authentication,
	AuthenticationResponseJSON,
	CreationOptionsJSON,
	Credential,
	CredentialDescriptorJSON,
	RegistrationResponseJSON,
	RequestOptionsJSON,
	ResidentKey,
	StoredCredential,
	Transport,
	UserVerification,
} from "./types.ts";

export interface WebAuthnOptions {
	rpId: string;
	rpName: string;
	origins: string[];
	timeout?: number;
}

export interface RegistrationOptionsInput {
	user: { id: Uint8Array | string; name: string; displayName?: string };
	excludeCredentials?: { id: string; transports?: Transport[] }[];
	userVerification?: UserVerification;
	residentKey?: ResidentKey;
	authenticatorAttachment?: "platform" | "cross-platform";
}

export interface AuthenticationOptionsInput {
	allowCredentials?: { id: string; transports?: Transport[] }[];
	userVerification?: UserVerification;
}

const transports = new Set<string>(["usb", "nfc", "ble", "smart-card", "hybrid", "internal"]);
const supportedAlgorithms = [algorithms.ES256, algorithms.EdDSA, algorithms.ES384, algorithms.ES512, algorithms.PS256, algorithms.RS256];

function descriptor(credential: { id: string; transports?: Transport[] }): CredentialDescriptorJSON {
	fromBase64Url(credential.id);
	return credential.transports?.length
		? { type: "public-key", id: credential.id, transports: credential.transports }
		: { type: "public-key", id: credential.id };
}

function decode(value: unknown, name: string): Uint8Array {
	try {
		return fromBase64Url(value as string);
	} catch {
		throw new WebAuthnError("invalid-response", `${name} is not base64url.`);
	}
}

function formatAaguid(bytes: Uint8Array): string {
	const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
	return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
	return new Uint8Array(await crypto.subtle.digest("SHA-256", plain(data)));
}

export class WebAuthn {
	readonly rpId: string;
	readonly rpName: string;
	readonly origins: ReadonlySet<string>;
	readonly timeout: number;

	constructor(options: WebAuthnOptions) {
		if (!options.rpId || options.rpId.includes("/") || options.rpId.includes(":"))
			throw new WebAuthnError("invalid-options", "rpId must be a domain without scheme or port.");
		if (!options.origins.length) throw new WebAuthnError("invalid-options", "At least one allowed origin is required.");

		this.rpId = options.rpId;
		this.rpName = options.rpName;
		this.origins = new Set(options.origins);
		this.timeout = options.timeout ?? 120_000;
	}

	registrationOptions(input: RegistrationOptionsInput): { options: CreationOptionsJSON; challenge: string } {
		const challenge = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
		const userId = typeof input.user.id === "string" ? input.user.id : toBase64Url(input.user.id);
		if (fromBase64Url(userId).length === 0 || fromBase64Url(userId).length > 64) throw new WebAuthnError("invalid-options", "User id must be 1 to 64 bytes.");

		const residentKey = input.residentKey ?? "discouraged";

		return {
			challenge,
			options: {
				rp: { id: this.rpId, name: this.rpName },
				user: { id: userId, name: input.user.name, displayName: input.user.displayName ?? input.user.name },
				challenge,
				pubKeyCredParams: supportedAlgorithms.map((alg) => ({ type: "public-key", alg })),
				timeout: this.timeout,
				excludeCredentials: (input.excludeCredentials ?? []).map(descriptor),
				authenticatorSelection: {
					residentKey,
					requireResidentKey: residentKey === "required",
					userVerification: input.userVerification ?? "preferred",
					...(input.authenticatorAttachment ? { authenticatorAttachment: input.authenticatorAttachment } : {}),
				},
				attestation: "none",
			},
		};
	}

	authenticationOptions(input: AuthenticationOptionsInput = {}): { options: RequestOptionsJSON; challenge: string } {
		const challenge = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));

		return {
			challenge,
			options: {
				rpId: this.rpId,
				challenge,
				timeout: this.timeout,
				allowCredentials: (input.allowCredentials ?? []).map(descriptor),
				userVerification: input.userVerification ?? "preferred",
			},
		};
	}

	async verifyRegistration(response: RegistrationResponseJSON, expected: { challenge: string; userVerification?: UserVerification }): Promise<Credential> {
		if (!response || response.type !== "public-key" || !response.response)
			throw new WebAuthnError("invalid-response", "Response is not a public key credential.");
		if (response.id !== response.rawId) throw new WebAuthnError("invalid-response", "Credential id and raw id differ.");

		const clientDataJSON = decode(response.response.clientDataJSON, "clientDataJSON");
		this.checkClientData(clientDataJSON, "webauthn.create", expected.challenge);

		const attestation = decodeCbor(decode(response.response.attestationObject, "attestationObject"));
		if (
			!(attestation instanceof Map) ||
			typeof attestation.get("fmt") !== "string" ||
			!(attestation.get("authData") instanceof Uint8Array) ||
			!(attestation.get("attStmt") instanceof Map)
		) {
			throw new WebAuthnError("invalid-response", "Attestation object is malformed.");
		}

		const authenticatorData = parseAuthenticatorData(attestation.get("authData") as Uint8Array);
		await this.checkAuthenticatorData(authenticatorData, expected.userVerification);

		const credential = authenticatorData.credential;
		if (!credential) throw new WebAuthnError("invalid-response", "Attested credential data is missing.");
		if (!equalBytes(credential.id, decode(response.rawId, "rawId")))
			throw new WebAuthnError("credential-mismatch", "Credential id does not match the authenticator data.");

		const publicKey = await importPublicKey(credential.publicKey);

		return {
			id: toBase64Url(credential.id),
			publicKey: toBase64Url(credential.publicKeyBytes),
			algorithm: publicKey.algorithm,
			signCount: authenticatorData.signCount,
			transports: (response.response.transports ?? []).filter((transport): transport is Transport => transports.has(transport)),
			aaguid: formatAaguid(credential.aaguid),
			userVerified: authenticatorData.userVerified,
			backupEligible: authenticatorData.backupEligible,
			backedUp: authenticatorData.backedUp,
		};
	}

	async verifyAuthentication(
		response: AuthenticationResponseJSON,
		expected: { challenge: string; credential: StoredCredential; userVerification?: UserVerification; userHandle?: string },
	): Promise<Authentication> {
		if (!response || response.type !== "public-key" || !response.response)
			throw new WebAuthnError("invalid-response", "Response is not a public key credential.");
		if (response.id !== response.rawId || response.rawId !== expected.credential.id)
			throw new WebAuthnError("credential-mismatch", "Response is for a different credential.");

		const clientDataJSON = decode(response.response.clientDataJSON, "clientDataJSON");
		this.checkClientData(clientDataJSON, "webauthn.get", expected.challenge);

		const rawAuthenticatorData = decode(response.response.authenticatorData, "authenticatorData");
		const authenticatorData = parseAuthenticatorData(rawAuthenticatorData);
		await this.checkAuthenticatorData(authenticatorData, expected.userVerification);

		if (expected.userHandle !== undefined && response.response.userHandle && response.response.userHandle !== expected.userHandle) {
			throw new WebAuthnError("user-mismatch", "Credential belongs to another user.");
		}

		const publicKey = await importPublicKey(decodeCbor(decode(expected.credential.publicKey, "Stored public key")));
		const signed = concatBytes(rawAuthenticatorData, await sha256(clientDataJSON));
		const valid = await publicKey.verify(decode(response.response.signature, "signature"), signed).catch(() => false);
		if (!valid) throw new WebAuthnError("invalid-signature", "Signature does not match the credential.");

		const stored = expected.credential.signCount;
		if ((authenticatorData.signCount !== 0 || stored !== 0) && authenticatorData.signCount <= stored) {
			throw new WebAuthnError("counter-regressed", "Signature counter did not increase. The authenticator may have been cloned.");
		}

		return {
			credentialId: expected.credential.id,
			signCount: authenticatorData.signCount,
			userVerified: authenticatorData.userVerified,
			backedUp: authenticatorData.backedUp,
		};
	}

	private checkClientData(bytes: Uint8Array, type: "webauthn.create" | "webauthn.get", challenge: string): void {
		let data: Record<string, unknown>;
		try {
			data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
		} catch {
			throw new WebAuthnError("invalid-response", "clientDataJSON is not valid JSON.");
		}

		if (data.type !== type) throw new WebAuthnError("type-mismatch", `Expected a ${type} response.`);
		if (typeof data.challenge !== "string" || !equalBytes(decode(data.challenge, "challenge"), decode(challenge, "Expected challenge"))) {
			throw new WebAuthnError("challenge-mismatch", "Challenge does not match.");
		}
		if (typeof data.origin !== "string" || !this.origins.has(data.origin))
			throw new WebAuthnError("origin-mismatch", `Origin ${String(data.origin)} is not allowed.`);
		if (data.crossOrigin === true) throw new WebAuthnError("origin-mismatch", "Cross origin requests are not allowed.");
	}

	private async checkAuthenticatorData(data: ReturnType<typeof parseAuthenticatorData>, userVerification: UserVerification = "preferred"): Promise<void> {
		if (!equalBytes(data.rpIdHash, await sha256(new TextEncoder().encode(this.rpId))))
			throw new WebAuthnError("rp-mismatch", "Credential belongs to another relying party.");
		if (!data.userPresent) throw new WebAuthnError("user-not-present", "User presence was not confirmed.");
		if (userVerification === "required" && !data.userVerified) throw new WebAuthnError("user-not-verified", "User verification was required.");
	}
}
