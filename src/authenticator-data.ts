import { decodeCborPrefix, type CborValue } from "./cbor.ts";
import { WebAuthnError } from "./errors.ts";

/** Bit masks used by the WebAuthn authenticator data flags byte. */
export const flags = { userPresent: 0x01, userVerified: 0x04, backupEligible: 0x08, backedUp: 0x10, attestedCredential: 0x40, extensions: 0x80 } as const;

/** Parsed fields from a WebAuthn authenticator data structure. */
export interface AuthenticatorData {
	/** SHA-256 hash of the relying party ID. */
	rpIdHash: Uint8Array;
	/** Whether the authenticator confirmed user presence. */
	userPresent: boolean;
	/** Whether the authenticator verified the user. */
	userVerified: boolean;
	/** Whether the credential can be backed up. */
	backupEligible: boolean;
	/** Whether the credential is currently backed up. */
	backedUp: boolean;
	/** Signature counter reported by the authenticator. */
	signCount: number;
	/** Attested credential data, when the response contains it. */
	credential: { aaguid: Uint8Array; id: Uint8Array; publicKey: CborValue; publicKeyBytes: Uint8Array } | null;
	/** Decoded authenticator extensions, when present. */
	extensions: CborValue | null;
}

/** Parse authenticator data and reject malformed fields or trailing bytes. */
export function parseAuthenticatorData(data: Uint8Array): AuthenticatorData {
	const invalid = (message: string) => new WebAuthnError("invalid-response", `Invalid authenticator data: ${message}`);
	if (data.length < 37) throw invalid("too short");

	const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
	const flagByte = data[32] as number;
	let position = 37;
	let credential: AuthenticatorData["credential"] = null;
	let extensions: CborValue | null = null;

	if (flagByte & flags.attestedCredential) {
		if (data.length < position + 18) throw invalid("attested credential data is cut off");
		const aaguid = data.slice(position, position + 16);
		const idLength = view.getUint16(position + 16);
		position += 18;
		if (idLength === 0 || idLength > 1023 || data.length < position + idLength) throw invalid("credential id has an invalid length");
		const id = data.slice(position, position + idLength);
		position += idLength;
		const key = decodeCborPrefix(data, position);
		credential = { aaguid, id, publicKey: key.value, publicKeyBytes: data.slice(position, key.end) };
		position = key.end;
	}

	if (flagByte & flags.extensions) {
		const parsed = decodeCborPrefix(data, position);
		extensions = parsed.value;
		position = parsed.end;
	}

	if (position !== data.length) throw invalid("unexpected trailing data");
	if (flagByte & flags.backedUp && !(flagByte & flags.backupEligible)) throw invalid("backed up credential is not backup eligible");

	return {
		rpIdHash: data.slice(0, 32),
		userPresent: (flagByte & flags.userPresent) !== 0,
		userVerified: (flagByte & flags.userVerified) !== 0,
		backupEligible: (flagByte & flags.backupEligible) !== 0,
		backedUp: (flagByte & flags.backedUp) !== 0,
		signCount: view.getUint32(33),
		credential,
		extensions,
	};
}
