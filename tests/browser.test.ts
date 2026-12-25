import { afterEach, beforeEach, describe, expect, test } from "bun:test";

import { authenticate, authenticateWithExtensions, extensionResultsJSON, isSupported, register, registerWithExtensions } from "../src/browser.ts";
import { toBase64Url } from "../src/base64url.ts";
import type { CreationOptionsJSON, RequestOptionsJSON } from "../src/types.ts";

const bytes = (...values: number[]) => Uint8Array.from(values).buffer;

const creation: CreationOptionsJSON = {
	rp: { id: "passky.org", name: "Passky" },
	user: { id: toBase64Url(bytes(1, 2, 3)), name: "testuser", displayName: "testuser" },
	challenge: toBase64Url(bytes(9, 9, 9, 9)),
	pubKeyCredParams: [{ type: "public-key", alg: -7 }],
	timeout: 1000,
	excludeCredentials: [{ type: "public-key", id: toBase64Url(bytes(7)), transports: ["usb"] }],
	authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
	attestation: "none",
};

const request: RequestOptionsJSON = {
	rpId: "passky.org",
	challenge: toBase64Url(bytes(8, 8, 8, 8)),
	timeout: 1000,
	allowCredentials: [],
	userVerification: "required",
};

let calls: Array<{ kind: "create" | "get"; options: CredentialCreationOptions | CredentialRequestOptions }>;
let outputs: Record<string, unknown>;
const saved = { window: (globalThis as Record<string, unknown>).window, credentials: Object.getOwnPropertyDescriptor(navigator, "credentials") };

function credential(response: Record<string, unknown>) {
	return {
		id: toBase64Url(bytes(5, 6)),
		rawId: bytes(5, 6),
		authenticatorAttachment: "platform",
		response,
		getClientExtensionResults: () => outputs,
	};
}

beforeEach(() => {
	calls = [];
	outputs = {};
	(globalThis as Record<string, unknown>).window = { isSecureContext: true, PublicKeyCredential: function PublicKeyCredential() {} };
	Object.defineProperty(navigator, "credentials", {
		configurable: true,
		value: {
			create: async (options: CredentialCreationOptions) => {
				calls.push({ kind: "create", options });
				return credential({ clientDataJSON: bytes(1), attestationObject: bytes(2), getTransports: () => ["internal"] });
			},
			get: async (options: CredentialRequestOptions) => {
				calls.push({ kind: "get", options });
				return credential({ clientDataJSON: bytes(1), authenticatorData: bytes(2), signature: bytes(3), userHandle: bytes(1, 2, 3) });
			},
		},
	});
});

afterEach(() => {
	(globalThis as Record<string, unknown>).window = saved.window;
	if (saved.credentials) Object.defineProperty(navigator, "credentials", saved.credentials);
	else delete (navigator as unknown as Record<string, unknown>).credentials;
});

describe("browser helpers", () => {
	test("isSupported needs a secure context", () => {
		expect(isSupported()).toBe(true);
		(globalThis as Record<string, unknown>).window = { isSecureContext: false, PublicKeyCredential: function PublicKeyCredential() {} };
		expect(isSupported()).toBe(false);
	});

	test("register and authenticate send no extensions and return empty extension results", async () => {
		const registration = await register(creation);
		const assertion = await authenticate(request);

		expect(calls.map((call) => "extensions" in (call.options.publicKey as object))).toEqual([false, false]);
		expect(registration.clientExtensionResults).toEqual({});
		expect(assertion.clientExtensionResults).toEqual({});
		expect(registration.response.transports).toEqual(["internal"]);
		expect(assertion.response.userHandle).toBe(toBase64Url(bytes(1, 2, 3)));
	});

	test("registerWithExtensions passes extensions and keeps PRF results out of the JSON", async () => {
		const salt = new Uint8Array(32).fill(4);
		outputs = { prf: { enabled: true, results: { first: bytes(42, 42) } }, credProps: { rk: true } };
		const { response, extensions } = await registerWithExtensions(creation, { prf: { eval: { first: salt } }, credProps: true });

		expect((calls[0]!.options.publicKey as PublicKeyCredentialCreationOptions).extensions).toEqual({ prf: { eval: { first: salt } }, credProps: true });
		expect(response.clientExtensionResults).toEqual({ prf: { enabled: true }, credProps: { rk: true } });
		expect(JSON.stringify(response)).not.toContain(toBase64Url(bytes(42, 42)));
		expect(new Uint8Array((extensions.prf?.results?.first as ArrayBuffer) ?? new ArrayBuffer(0))).toEqual(Uint8Array.of(42, 42));
	});

	test("authenticateWithExtensions returns the PRF secret only in the raw outputs", async () => {
		outputs = { prf: { results: { first: bytes(1, 1), second: bytes(2, 2) } }, largeBlob: { blob: bytes(3, 4) } };
		const { response, extensions } = await authenticateWithExtensions(request, { prf: { eval: { first: new Uint8Array(32) } } });

		expect(response.clientExtensionResults).toEqual({ largeBlob: { blob: toBase64Url(bytes(3, 4)) } });
		expect(extensions.prf?.results?.second).toBeInstanceOf(ArrayBuffer);
		expect(JSON.parse(JSON.stringify(response))).toEqual(response);
	});

	test("extensionResultsJSON keeps prf.enabled and drops everything else of prf", () => {
		expect(extensionResultsJSON({ prf: { enabled: false, results: { first: bytes(1) } } } as never)).toEqual({ prf: { enabled: false } });
		expect(extensionResultsJSON({ prf: { results: { first: bytes(1) } } } as never)).toEqual({});
		expect(extensionResultsJSON({ appid: true } as never)).toEqual({ appid: true });
	});
});
