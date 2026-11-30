/** How strongly an authenticator should require user verification. */
export type UserVerification = "required" | "preferred" | "discouraged";
/** Whether a credential should be discoverable without an allow list. */
export type ResidentKey = "required" | "preferred" | "discouraged";
/** Connection methods reported for a credential. */
export type Transport = "usb" | "nfc" | "ble" | "smart-card" | "hybrid" | "internal";

/** A public key credential that the browser should allow or exclude. */
export interface CredentialDescriptorJSON {
	/** WebAuthn credential type. */
	type: "public-key";
	/** Base64url encoded credential ID. */
	id: string;
	/** Known connection methods for this credential. */
	transports?: Transport[];
}

/** JSON registration options that can be sent to the browser. */
export interface CreationOptionsJSON {
	/** Relying party domain and display name. */
	rp: { id: string; name: string };
	/** User ID and names shown during registration. The ID is base64url encoded. */
	user: { id: string; name: string; displayName: string };
	/** Base64url encoded challenge generated for this request. */
	challenge: string;
	/** Accepted public key algorithms in order of preference. */
	pubKeyCredParams: { type: "public-key"; alg: number }[];
	/** Request timeout in milliseconds. */
	timeout: number;
	/** Credentials that should not be registered again. */
	excludeCredentials: CredentialDescriptorJSON[];
	/** Authenticator requirements for this registration. */
	authenticatorSelection: {
		/** Whether the credential should be discoverable. */
		residentKey: ResidentKey;
		/** Whether a discoverable credential is required. */
		requireResidentKey: boolean;
		/** Requested level of user verification. */
		userVerification: UserVerification;
		/** Optional restriction to platform or roaming authenticators. */
		authenticatorAttachment?: "platform" | "cross-platform";
	};
	/** Attestation preference. This package requests none. */
	attestation: "none";
}

/** JSON authentication options that can be sent to the browser. */
export interface RequestOptionsJSON {
	/** Domain that identifies the relying party. */
	rpId: string;
	/** Base64url encoded challenge generated for this request. */
	challenge: string;
	/** Request timeout in milliseconds. */
	timeout: number;
	/** Credentials the browser may use. An empty list permits discoverable credentials. */
	allowCredentials: CredentialDescriptorJSON[];
	/** Requested level of user verification. */
	userVerification: UserVerification;
}

/** JSON credential response returned by browser registration. */
export interface RegistrationResponseJSON {
	/** Credential ID in base64url form. */
	id: string;
	/** Raw credential ID in base64url form. */
	rawId: string;
	/** WebAuthn credential type. */
	type: "public-key";
	/** Client data, attestation object, and optional transports. Binary fields are base64url encoded. */
	response: {
		/** Base64url encoded client data JSON. */
		clientDataJSON: string;
		/** Base64url encoded attestation object. */
		attestationObject: string;
		/** Connection methods reported by the authenticator. */
		transports?: string[];
	};
	/** Whether the credential came from a platform or roaming authenticator. */
	authenticatorAttachment?: string | null;
	/** Extension outputs returned by the browser. */
	clientExtensionResults?: Record<string, unknown>;
}

/** JSON credential response returned by browser authentication. */
export interface AuthenticationResponseJSON {
	/** Credential ID in base64url form. */
	id: string;
	/** Raw credential ID in base64url form. */
	rawId: string;
	/** WebAuthn credential type. */
	type: "public-key";
	/** Signed response data. Binary fields are base64url encoded. */
	response: {
		/** Base64url encoded client data JSON. */
		clientDataJSON: string;
		/** Base64url encoded authenticator data. */
		authenticatorData: string;
		/** Base64url encoded signature. */
		signature: string;
		/** Base64url encoded user handle, when supplied by the authenticator. */
		userHandle?: string | null;
	};
	/** Whether the credential came from a platform or roaming authenticator. */
	authenticatorAttachment?: string | null;
	/** Extension outputs returned by the browser. */
	clientExtensionResults?: Record<string, unknown>;
}

/** Credential details returned after successful registration. */
export interface Credential {
	/** Base64url encoded credential ID. */
	id: string;
	/** Base64url encoded COSE public key. */
	publicKey: string;
	/** COSE algorithm identifier for the public key. */
	algorithm: number;
	/** Signature counter reported during registration. */
	signCount: number;
	/** Supported connection methods reported by the browser. */
	transports: Transport[];
	/** Authenticator AAGUID in UUID form. */
	aaguid: string;
	/** Whether the authenticator verified the user. */
	userVerified: boolean;
	/** Whether the credential can be backed up. */
	backupEligible: boolean;
	/** Whether the credential is currently backed up. */
	backedUp: boolean;
}

/** Credential data required to verify later authentication responses. */
export interface StoredCredential {
	/** Base64url encoded credential ID. */
	id: string;
	/** Base64url encoded COSE public key. */
	publicKey: string;
	/** Last accepted signature counter. */
	signCount: number;
}

/** Result returned after successful authentication. */
export interface Authentication {
	/** Base64url encoded ID of the credential used. */
	credentialId: string;
	/** New signature counter to persist with the credential. */
	signCount: number;
	/** Whether the authenticator verified the user. */
	userVerified: boolean;
	/** Whether the credential is currently backed up. */
	backedUp: boolean;
}
