import { describe, expect, test } from "bun:test";

import { fromBase64Url, toBase64Url } from "../src/base64url.ts";
import { decodeCbor } from "../src/cbor.ts";
import { derToRaw } from "../src/cose.ts";
import { WebAuthn, WebAuthnError, type StoredCredential, type WebAuthnErrorCode } from "../src/webauthn.ts";
import { encodeCbor, rawToDer, SoftwareAuthenticator, type Algorithm, type Tampering } from "./support/authenticator.ts";

const webauthn = new WebAuthn({ rpId: "passky.org", rpName: "Passky", origins: ["https://vault.passky.org", "tauri://localhost"] });
const user = { id: Uint8Array.of(1, 2, 3, 4), name: "testuser" };

async function expectCode(promise: Promise<unknown>, code: WebAuthnErrorCode): Promise<void> {
	const error = await promise.then(
		() => null,
		(caught) => caught,
	);

	expect(error).toBeInstanceOf(WebAuthnError);
	expect(error.code).toBe(code);
}

async function registered(algorithm: Algorithm = "ES256", options: { counter?: boolean } = {}) {
	const authenticator = await SoftwareAuthenticator.create(algorithm, "https://vault.passky.org", options);
	const { options: creation, challenge } = webauthn.registrationOptions({ user });
	const credential = await webauthn.verifyRegistration(await authenticator.register(creation), { challenge });

	return { authenticator, credential, stored: { id: credential.id, publicKey: credential.publicKey, signCount: credential.signCount } as StoredCredential };
}

async function signIn(
	authenticator: SoftwareAuthenticator,
	stored: StoredCredential,
	tampering: Tampering = {},
	expected: { userVerification?: "required"; userHandle?: string } = {},
) {
	const { options, challenge } = webauthn.authenticationOptions({ allowCredentials: [{ id: stored.id }] });

	return webauthn.verifyAuthentication(await authenticator.authenticate(options, tampering), { challenge, credential: stored, ...expected });
}

describe("options", () => {
	test("registration options ask for no attestation and list every supported algorithm", () => {
		const { options, challenge } = webauthn.registrationOptions({
			user: { ...user, displayName: "Test User" },
			excludeCredentials: [{ id: "AQID", transports: ["usb"] }],
			userVerification: "required",
		});

		expect(options).toMatchObject({
			rp: { id: "passky.org", name: "Passky" },
			user: { id: "AQIDBA", name: "testuser", displayName: "Test User" },
			challenge,
			excludeCredentials: [{ type: "public-key", id: "AQID", transports: ["usb"] }],
			authenticatorSelection: { residentKey: "discouraged", requireResidentKey: false, userVerification: "required" },
			attestation: "none",
		});
		expect(options.pubKeyCredParams.map((parameter) => parameter.alg)).toEqual([-7, -8, -35, -36, -37, -257]);
		expect(fromBase64Url(challenge)).toHaveLength(32);
	});

	test("every call uses a new challenge", () => {
		const challenges = new Set(Array.from({ length: 200 }, () => webauthn.authenticationOptions().challenge));

		expect(challenges.size).toBe(200);
	});

	test("authentication options name the relying party and the allowed credentials", () => {
		const { options } = webauthn.authenticationOptions({ allowCredentials: [{ id: "AQID" }], userVerification: "discouraged" });

		expect(options).toMatchObject({
			rpId: "passky.org",
			allowCredentials: [{ type: "public-key", id: "AQID" }],
			userVerification: "discouraged",
			timeout: 120_000,
		});
	});

	test("refuse invalid configuration", () => {
		expect(() => new WebAuthn({ rpId: "https://passky.org", rpName: "Passky", origins: ["https://passky.org"] })).toThrow(WebAuthnError);
		expect(() => new WebAuthn({ rpId: "passky.org:443", rpName: "Passky", origins: ["https://passky.org"] })).toThrow(WebAuthnError);
		expect(() => new WebAuthn({ rpId: "passky.org", rpName: "Passky", origins: [] })).toThrow(WebAuthnError);
		expect(() => webauthn.registrationOptions({ user: { id: new Uint8Array(65), name: "x" } })).toThrow(WebAuthnError);
		expect(() => webauthn.authenticationOptions({ allowCredentials: [{ id: "not base64url!" }] })).toThrow();
	});
});

describe.each(["ES256", "ES384", "EdDSA", "RS256", "PS256"] as const)("%s credentials", (algorithm) => {
	test("register and sign in repeatedly", async () => {
		const { authenticator, credential, stored } = await registered(algorithm);

		expect(credential).toMatchObject({
			id: toBase64Url(authenticator.credentialId),
			signCount: 0,
			transports: ["usb", "nfc"],
			aaguid: "abababab-abab-abab-abab-abababababab",
			userVerified: true,
			backupEligible: false,
			backedUp: false,
		});
		expect(credential.algorithm).toBe({ ES256: -7, ES384: -35, EdDSA: -8, RS256: -257, PS256: -37 }[algorithm]);

		let current = stored;
		for (let i = 1; i <= 3; i++) {
			const result = await signIn(authenticator, current);
			expect(result).toEqual({ credentialId: stored.id, signCount: i, userVerified: true, backedUp: false });
			current = { ...current, signCount: result.signCount };
		}
	});

	test("refuse a modified signature", async () => {
		const { authenticator, stored } = await registered(algorithm);

		await expectCode(
			signIn(authenticator, stored, {
				signature: (signature) => {
					const changed = signature.slice();
					changed[changed.length - 5]! ^= 1;
					return changed;
				},
			}),
			"invalid-signature",
		);
	});
});

describe("registration is refused", () => {
	const cases: [string, Tampering, WebAuthnErrorCode][] = [
		["for another challenge", { challenge: toBase64Url(new Uint8Array(32)) }, "challenge-mismatch"],
		["from another origin", { origin: "https://evil.example" }, "origin-mismatch"],
		["from a look alike origin", { origin: "https://vault.passky.org.evil.example" }, "origin-mismatch"],
		["across origins", { crossOrigin: true }, "origin-mismatch"],
		["when it is a sign in", { type: "webauthn.get" }, "type-mismatch"],
		["for another relying party", { rpId: "evil.example" }, "rp-mismatch"],
		["without user presence", { flags: 0x44 }, "user-not-present"],
		["with trailing authenticator data", { trailing: true }, "invalid-response"],
		["with backup state but no backup eligibility", { flags: 0x55 }, "invalid-response"],
		["without attested credential data", { flags: 0x05 }, "invalid-response"],
	];

	test.each(cases)("%s", async (_name, tampering, code) => {
		const authenticator = await SoftwareAuthenticator.create();
		const { options, challenge } = webauthn.registrationOptions({ user });

		await expectCode(webauthn.verifyRegistration(await authenticator.register(options, tampering), { challenge }), code);
	});

	test("without user verification when it is required", async () => {
		const authenticator = await SoftwareAuthenticator.create();
		const { options, challenge } = webauthn.registrationOptions({ user, userVerification: "required" });

		await expectCode(
			webauthn.verifyRegistration(await authenticator.register(options, { flags: 0x41 }), { challenge, userVerification: "required" }),
			"user-not-verified",
		);
		expect(await webauthn.verifyRegistration(await authenticator.register(options, { flags: 0x41 }), { challenge })).toMatchObject({ userVerified: false });
	});

	test("when the credential id does not match", async () => {
		const authenticator = await SoftwareAuthenticator.create();
		const { options, challenge } = webauthn.registrationOptions({ user });
		const response = await authenticator.register(options);
		const other = toBase64Url(new Uint8Array(32).fill(7));

		await expectCode(webauthn.verifyRegistration({ ...response, id: other, rawId: other }, { challenge }), "credential-mismatch");
		await expectCode(webauthn.verifyRegistration({ ...response, id: other }, { challenge }), "invalid-response");
	});

	test("for RSA keys shorter than 2048 bits", async () => {
		const authenticator = await SoftwareAuthenticator.create("RS256", "https://vault.passky.org", { rsaBits: 1024 });
		const { options, challenge } = webauthn.registrationOptions({ user });

		await expectCode(webauthn.verifyRegistration(await authenticator.register(options), { challenge }), "invalid-key");
	});

	test.each([
		[
			"an unknown key type",
			new Map<number, number | Uint8Array>([
				[1, 4],
				[3, -7],
			]),
			"unsupported-algorithm",
		],
		[
			"secp256k1",
			new Map<number, number | Uint8Array>([
				[1, 2],
				[3, -47],
				[-1, 8],
				[-2, new Uint8Array(32)],
				[-3, new Uint8Array(32)],
			]),
			"unsupported-algorithm",
		],
		[
			"a P-256 point of the wrong size",
			new Map<number, number | Uint8Array>([
				[1, 2],
				[3, -7],
				[-1, 1],
				[-2, new Uint8Array(31)],
				[-3, new Uint8Array(32)],
			]),
			"invalid-key",
		],
		[
			"a point that is not on the curve",
			new Map<number, number | Uint8Array>([
				[1, 2],
				[3, -7],
				[-1, 1],
				[-2, new Uint8Array(32).fill(1)],
				[-3, new Uint8Array(32).fill(2)],
			]),
			"invalid-key",
		],
		[
			"an algorithm that does not fit the key",
			new Map<number, number | Uint8Array>([
				[1, 1],
				[3, -7],
				[-1, 6],
				[-2, new Uint8Array(32)],
			]),
			"unsupported-algorithm",
		],
	] as const)("for a public key with %s", async (_name, key, code) => {
		const authenticator = await SoftwareAuthenticator.create();
		const { options, challenge } = webauthn.registrationOptions({ user });
		const response = await authenticator.register(options);
		const attestation = decodeCbor(fromBase64Url(response.response.attestationObject)) as Map<string, unknown>;
		const authData = attestation.get("authData") as Uint8Array;
		const keyStart = 37 + 16 + 2 + authenticator.credentialId.length;
		const changed = new Uint8Array([...authData.subarray(0, keyStart), ...encodeCbor(key as Map<number, number | Uint8Array>)]);
		const attestationObject = toBase64Url(
			encodeCbor(
				new Map<string, never>([
					["fmt", "none" as never],
					["attStmt", new Map() as never],
					["authData", changed as never],
				]),
			),
		);

		await expectCode(webauthn.verifyRegistration({ ...response, response: { ...response.response, attestationObject } }, { challenge }), code);
	});
});

describe("sign in is refused", () => {
	const cases: [string, Tampering, WebAuthnErrorCode][] = [
		["for another challenge", { challenge: toBase64Url(new Uint8Array(32)) }, "challenge-mismatch"],
		["from another origin", { origin: "http://vault.passky.org" }, "origin-mismatch"],
		["when it is a registration", { type: "webauthn.create" }, "type-mismatch"],
		["for another relying party", { rpId: "evil.example" }, "rp-mismatch"],
		["without user presence", { flags: 0x04 }, "user-not-present"],
		["with trailing authenticator data", { trailing: true }, "invalid-response"],
	];

	test.each(cases)("%s", async (_name, tampering, code) => {
		const { authenticator, stored } = await registered();

		await expectCode(signIn(authenticator, stored, tampering), code);
	});

	test("without user verification when it is required", async () => {
		const { authenticator, stored } = await registered();

		await expectCode(signIn(authenticator, stored, { flags: 0x01 }, { userVerification: "required" }), "user-not-verified");
	});

	test("when the counter goes backwards", async () => {
		const { authenticator, stored } = await registered();

		await expectCode(signIn(authenticator, { ...stored, signCount: 5 }), "counter-regressed");
		await expectCode(signIn(authenticator, { ...stored, signCount: 3 }, { signCount: 3 }), "counter-regressed");
		await expectCode(signIn(authenticator, { ...stored, signCount: 3 }, { signCount: 0 }), "counter-regressed");
	});

	test("but accepts authenticators that never count", async () => {
		const { authenticator, stored } = await registered("ES256", { counter: false });

		expect((await signIn(authenticator, stored)).signCount).toBe(0);
		expect((await signIn(authenticator, stored)).signCount).toBe(0);
	});

	test("with the key of another credential", async () => {
		const first = await registered();
		const second = await registered();
		const { options, challenge } = webauthn.authenticationOptions();
		const assertion = await second.authenticator.authenticate(options);

		await expectCode(webauthn.verifyAuthentication(assertion, { challenge, credential: first.stored }), "credential-mismatch");
		await expectCode(
			webauthn.verifyAuthentication({ ...assertion, id: first.stored.id, rawId: first.stored.id }, { challenge, credential: first.stored }),
			"invalid-signature",
		);
	});

	test("for another user", async () => {
		const { authenticator, stored } = await registered();

		await expectCode(signIn(authenticator, stored, { userHandle: "AQID" }, { userHandle: "AQIDBA" }), "user-mismatch");
		expect(await signIn(authenticator, { ...stored, signCount: 1 }, { userHandle: "AQIDBA" }, { userHandle: "AQIDBA" })).toMatchObject({ signCount: 2 });
	});

	test.each([
		["clientDataJSON", "not base64url!"],
		["authenticatorData", "AAAA"],
		["signature", "%%%"],
	])("with an invalid %s", async (field, value) => {
		const { authenticator, stored } = await registered();
		const { options, challenge } = webauthn.authenticationOptions();
		const assertion = await authenticator.authenticate(options);

		await expectCode(
			webauthn.verifyAuthentication({ ...assertion, response: { ...assertion.response, [field]: value } }, { challenge, credential: stored }),
			"invalid-response",
		);
	});

	test("for responses that are not public key credentials", async () => {
		const { stored } = await registered();

		await expectCode(webauthn.verifyAuthentication({ type: "password" } as never, { challenge: "AAAA", credential: stored }), "invalid-response");
		await expectCode(webauthn.verifyAuthentication(null as never, { challenge: "AAAA", credential: stored }), "invalid-response");
	});
});

describe("CBOR", () => {
	const bytes = (...values: number[]) => Uint8Array.from(values);

	test("decodes the values authenticators use", () => {
		expect(decodeCbor(bytes(0x00))).toBe(0);
		expect(decodeCbor(bytes(0x18, 0x64))).toBe(100);
		expect(decodeCbor(bytes(0x19, 0x03, 0xe8))).toBe(1000);
		expect(decodeCbor(bytes(0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00))).toBe(1000000000000);
		expect(decodeCbor(bytes(0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff))).toBe(18446744073709551615n);
		expect(decodeCbor(bytes(0x38, 0x63))).toBe(-100);
		expect(decodeCbor(bytes(0x43, 1, 2, 3))).toEqual(bytes(1, 2, 3));
		expect(decodeCbor(bytes(0x64, 0x49, 0x45, 0x54, 0x46))).toBe("IETF");
		expect(decodeCbor(bytes(0x83, 0x01, 0x02, 0x03))).toEqual([1, 2, 3]);
		expect(decodeCbor(bytes(0xa2, 0x01, 0x02, 0x20, 0x61, 0x61))).toEqual(
			new Map<number, number | string>([
				[1, 2],
				[-1, "a"],
			]),
		);
		expect(decodeCbor(bytes(0xf4))).toBe(false);
		expect(decodeCbor(bytes(0xf5))).toBe(true);
		expect(decodeCbor(bytes(0xf6))).toBeNull();
		expect(decodeCbor(bytes(0xf9, 0x3c, 0x00))).toBe(1);
		expect(decodeCbor(bytes(0xfa, 0x47, 0xc3, 0x50, 0x00))).toBe(100000);
		expect(decodeCbor(bytes(0xc1, 0x1a, 0x51, 0x4b, 0x67, 0xb0))).toBe(1363896240);
	});

	test.each([
		["indefinite length", [0x9f, 0x01, 0xff]],
		["reserved information", [0x1c]],
		["duplicate map keys", [0xa2, 0x01, 0x02, 0x01, 0x03]],
		["truncated data", [0x43, 0x01]],
		["a length that does not fit", [0x5a, 0xff, 0xff, 0xff, 0xff]],
		["an array longer than the data", [0x9a, 0x00, 0x10, 0x00, 0x00]],
		["invalid UTF-8", [0x62, 0xc3, 0x28]],
		["trailing data", [0x01, 0x02]],
		["deep nesting", Array.from({ length: 40 }, () => 0x81)],
	])("refuses %s", (_name, values) => {
		expect(() => decodeCbor(Uint8Array.from(values))).toThrow(WebAuthnError);
	});
});

describe("DER signatures", () => {
	test("convert to fixed size raw signatures", () => {
		const raw = Uint8Array.from({ length: 64 }, (_, i) => (i === 0 || i === 32 ? 0x80 : i));

		expect(derToRaw(rawToDer(raw), 32)).toEqual(raw);
	});

	test("handle short and padded integers", () => {
		const raw = new Uint8Array(64);
		raw[31] = 5;
		raw[63] = 9;

		expect(derToRaw(Uint8Array.of(0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x09), 32)).toEqual(raw);
		expect(derToRaw(Uint8Array.of(0x30, 0x08, 0x02, 0x02, 0x00, 0x05, 0x02, 0x02, 0x00, 0x09), 32)).toEqual(raw);
	});

	test.each([
		["no sequence", [0x31, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x09]],
		["a wrong length", [0x30, 0x07, 0x02, 0x01, 0x05, 0x02, 0x01, 0x09]],
		["a missing integer", [0x30, 0x03, 0x02, 0x01, 0x05]],
		["an integer that is too long", [0x30, 0x25, 0x02, 0x21, ...Array(33).fill(1), 0x02, 0x00]],
		["trailing data", [0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x09, 0x00]],
	])("refuse %s", (_name, values) => {
		expect(() => derToRaw(Uint8Array.from(values), 32)).toThrow(WebAuthnError);
	});
});

describe("base64url", () => {
	test("round trips bytes", () => {
		for (const length of [0, 1, 2, 3, 31, 32, 33, 255]) {
			const bytes = crypto.getRandomValues(new Uint8Array(length));
			expect(fromBase64Url(toBase64Url(bytes))).toEqual(bytes);
		}
	});

	test("refuses padding, standard base64 characters and impossible lengths", () => {
		for (const value of ["AQID==", "a+b/", "A", "AQ ID"]) expect(() => fromBase64Url(value)).toThrow();
	});
});
