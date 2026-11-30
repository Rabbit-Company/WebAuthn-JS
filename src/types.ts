export type UserVerification = "required" | "preferred" | "discouraged";
export type ResidentKey = "required" | "preferred" | "discouraged";
export type Transport = "usb" | "nfc" | "ble" | "smart-card" | "hybrid" | "internal";

export interface CredentialDescriptorJSON {
	type: "public-key";
	id: string;
	transports?: Transport[];
}

export interface CreationOptionsJSON {
	rp: { id: string; name: string };
	user: { id: string; name: string; displayName: string };
	challenge: string;
	pubKeyCredParams: { type: "public-key"; alg: number }[];
	timeout: number;
	excludeCredentials: CredentialDescriptorJSON[];
	authenticatorSelection: {
		residentKey: ResidentKey;
		requireResidentKey: boolean;
		userVerification: UserVerification;
		authenticatorAttachment?: "platform" | "cross-platform";
	};
	attestation: "none";
}

export interface RequestOptionsJSON {
	rpId: string;
	challenge: string;
	timeout: number;
	allowCredentials: CredentialDescriptorJSON[];
	userVerification: UserVerification;
}

export interface RegistrationResponseJSON {
	id: string;
	rawId: string;
	type: "public-key";
	response: { clientDataJSON: string; attestationObject: string; transports?: string[] };
	authenticatorAttachment?: string | null;
	clientExtensionResults?: Record<string, unknown>;
}

export interface AuthenticationResponseJSON {
	id: string;
	rawId: string;
	type: "public-key";
	response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string | null };
	authenticatorAttachment?: string | null;
	clientExtensionResults?: Record<string, unknown>;
}

export interface Credential {
	id: string;
	publicKey: string;
	algorithm: number;
	signCount: number;
	transports: Transport[];
	aaguid: string;
	userVerified: boolean;
	backupEligible: boolean;
	backedUp: boolean;
}

export interface StoredCredential {
	id: string;
	publicKey: string;
	signCount: number;
}

export interface Authentication {
	credentialId: string;
	signCount: number;
	userVerified: boolean;
	backedUp: boolean;
}
