export type WebAuthnErrorCode =
	| "invalid-response"
	| "invalid-options"
	| "challenge-mismatch"
	| "origin-mismatch"
	| "type-mismatch"
	| "rp-mismatch"
	| "user-not-present"
	| "user-not-verified"
	| "credential-mismatch"
	| "user-mismatch"
	| "unsupported-algorithm"
	| "invalid-key"
	| "invalid-signature"
	| "counter-regressed";

export class WebAuthnError extends Error {
	constructor(
		readonly code: WebAuthnErrorCode,
		message: string,
	) {
		super(message);
		this.name = "WebAuthnError";
	}
}
