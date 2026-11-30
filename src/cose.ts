import { plain, toBase64Url } from "./base64url.ts";
import type { CborValue } from "./cbor.ts";
import { WebAuthnError } from "./errors.ts";

/** COSE algorithm identifiers supported when verifying credential signatures. */
export const algorithms = { ES256: -7, ES384: -35, ES512: -36, EdDSA: -8, RS256: -257, PS256: -37 } as const;

/** One of the supported COSE algorithm identifiers. */
export type CoseAlgorithm = (typeof algorithms)[keyof typeof algorithms];

/** Imported public key and its signature verification function. */
export interface PublicKey {
	/** COSE algorithm used by this key. */
	algorithm: CoseAlgorithm;
	/** Verify a signature over the supplied bytes. */
	verify(signature: Uint8Array, data: Uint8Array): Promise<boolean>;
}

const curves: Record<number, { name: string; size: number; hash: string; algorithm: CoseAlgorithm }> = {
	1: { name: "P-256", size: 32, hash: "SHA-256", algorithm: -7 },
	2: { name: "P-384", size: 48, hash: "SHA-384", algorithm: -35 },
	3: { name: "P-521", size: 66, hash: "SHA-512", algorithm: -36 },
};

function bytesOf(map: Map<CborValue, CborValue>, key: number): Uint8Array {
	const value = map.get(key);
	if (!(value instanceof Uint8Array)) throw new WebAuthnError("invalid-key", `Public key parameter ${key} is missing.`);
	return value;
}

/** Convert a DER encoded ECDSA signature to fixed width raw signature bytes. */
export function derToRaw(signature: Uint8Array, size: number): Uint8Array {
	const invalid = () => new WebAuthnError("invalid-signature", "Signature is not valid DER.");
	let position = 0;

	const take = (): number => {
		if (position >= signature.length) throw invalid();
		return signature[position++] as number;
	};

	const lengthOf = (): number => {
		const first = take();
		if (first < 0x80) return first;
		if (first !== 0x81) throw invalid();
		return take();
	};

	const integer = (): Uint8Array => {
		if (take() !== 0x02) throw invalid();
		const length = lengthOf();
		if (length === 0 || position + length > signature.length) throw invalid();
		let value = signature.subarray(position, position + length);
		position += length;
		while (value.length > 1 && value[0] === 0) value = value.subarray(1);
		if (value.length > size) throw invalid();
		const padded = new Uint8Array(size);
		padded.set(value, size - value.length);
		return padded;
	};

	if (take() !== 0x30) throw invalid();
	const sequenceLength = lengthOf();
	if (position + sequenceLength !== signature.length) throw invalid();

	const r = integer();
	const s = integer();
	if (position !== signature.length) throw invalid();

	const raw = new Uint8Array(size * 2);
	raw.set(r);
	raw.set(s, size);
	return raw;
}

/** Import a COSE public key for signature verification. */
export async function importPublicKey(cose: CborValue): Promise<PublicKey> {
	if (!(cose instanceof Map)) throw new WebAuthnError("invalid-key", "Public key is not a COSE key.");

	const keyType = cose.get(1);
	const algorithm = cose.get(3);

	try {
		if (keyType === 2) {
			const curve = curves[cose.get(-1) as number];
			if (!curve || algorithm !== curve.algorithm)
				throw new WebAuthnError("unsupported-algorithm", "Elliptic curve key uses an unsupported curve or algorithm.");

			const x = bytesOf(cose, -2);
			const y = bytesOf(cose, -3);
			if (x.length !== curve.size || y.length !== curve.size) throw new WebAuthnError("invalid-key", "Elliptic curve point has the wrong size.");

			const point = new Uint8Array(1 + curve.size * 2);
			point[0] = 0x04;
			point.set(x, 1);
			point.set(y, 1 + curve.size);
			const key = await crypto.subtle.importKey("raw", plain(point), { name: "ECDSA", namedCurve: curve.name }, false, ["verify"]);

			return {
				algorithm: curve.algorithm,
				verify: (signature, data) => crypto.subtle.verify({ name: "ECDSA", hash: curve.hash }, key, plain(derToRaw(signature, curve.size)), plain(data)),
			};
		}

		if (keyType === 1) {
			if (cose.get(-1) !== 6 || algorithm !== -8) throw new WebAuthnError("unsupported-algorithm", "Only Ed25519 is supported for EdDSA.");

			const x = bytesOf(cose, -2);
			if (x.length !== 32) throw new WebAuthnError("invalid-key", "Ed25519 key has the wrong size.");
			const key = await crypto.subtle.importKey("raw", plain(x), { name: "Ed25519" }, false, ["verify"]);

			return { algorithm: -8, verify: (signature, data) => crypto.subtle.verify({ name: "Ed25519" }, key, plain(signature), plain(data)) };
		}

		if (keyType === 3) {
			if (algorithm !== -257 && algorithm !== -37) throw new WebAuthnError("unsupported-algorithm", "RSA key uses an unsupported algorithm.");

			const n = bytesOf(cose, -1);
			const e = bytesOf(cose, -2);
			const modulus = n[0] === 0 ? n.subarray(1) : n;
			if (modulus.length < 256) throw new WebAuthnError("invalid-key", "RSA keys must be at least 2048 bits.");

			const pss = algorithm === -37;
			const parameters = pss ? { name: "RSA-PSS", hash: "SHA-256" } : { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
			const key = await crypto.subtle.importKey("jwk", { kty: "RSA", n: toBase64Url(modulus), e: toBase64Url(e), ext: true }, parameters, false, ["verify"]);

			return {
				algorithm,
				verify: (signature, data) =>
					crypto.subtle.verify(pss ? { name: "RSA-PSS", saltLength: 32 } : { name: "RSASSA-PKCS1-v1_5" }, key, plain(signature), plain(data)),
			};
		}
	} catch (error) {
		if (error instanceof WebAuthnError) throw error;
		throw new WebAuthnError("invalid-key", "Public key could not be imported.");
	}

	throw new WebAuthnError("unsupported-algorithm", "Public key type is not supported.");
}
