/** Reason a registration or authentication response was rejected. */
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

/** Error raised when WebAuthn options or responses fail validation. */
export class WebAuthnError extends Error {
	/**
	 * Create an error with a stable code and a readable message.
	 *
	 * @param code Machine readable reason for the failure.
	 * @param message Description of the failed check.
	 */
	constructor(
		readonly code: WebAuthnErrorCode,
		message: string,
	) {
		super(message);
		this.name = "WebAuthnError";
	}
}
