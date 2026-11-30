import { WebAuthn, WebAuthnError, algorithms, type Credential, type ResidentKey, type Transport, type UserVerification } from "../../src/webauthn.ts";
import { authenticate, isSupported, register } from "../../src/browser.ts";

interface Saved {
	id: string;
	publicKey: string;
	algorithm: number;
	signCount: number;
	transports: Transport[];
	username: string;
	userHandle: string;
	created: string;
}

type State = "passed" | "failed" | "info";

const STORAGE_KEY = "webauthn-demo-credentials";
const ZERO_AAGUID = "00000000-0000-0000-0000-000000000000";
const site = new WebAuthn({ rpId: location.hostname, rpName: "WebAuthn demo", origins: [location.origin] });
const algorithmNames = new Map<number, string>(Object.entries(algorithms).map(([name, id]) => [id, name]));

const failures: Record<string, string> = {
	"invalid-response": "The response is malformed",
	"challenge-mismatch": "The challenge does not match",
	"origin-mismatch": "The origin is not allowed",
	"type-mismatch": "The response is of the wrong type",
	"rp-mismatch": "The credential belongs to another site",
	"user-not-present": "The user was not present",
	"user-not-verified": "The user was not verified, but verification was required",
	"credential-mismatch": "The response is for another credential",
	"user-mismatch": "The credential belongs to another user",
	"unsupported-algorithm": "The key uses an unsupported algorithm",
	"invalid-key": "The public key is invalid",
	"invalid-signature": "The signature is invalid",
	"counter-regressed": "The signature counter went backwards, the authenticator may be cloned",
};

const element = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const registerForm = element<HTMLFormElement>("register");
const signInForm = element<HTMLFormElement>("signin");

function load(): Saved[] {
	try {
		const value = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
		return Array.isArray(value) ? value : [];
	} catch {
		return [];
	}
}

function store(saved: Saved[]): void {
	localStorage.setItem(STORAGE_KEY, JSON.stringify(saved));
	renderSaved();
}

function base64url(bytes: Uint8Array): string {
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function shortId(id: string): string {
	return id.length > 12 ? `${id.slice(0, 6)}…${id.slice(-4)}` : id;
}

function clientData(encoded: string): { origin?: string } {
	try {
		return JSON.parse(atob(encoded.replace(/-/g, "+").replace(/_/g, "/")));
	} catch {
		return {};
	}
}

function make<K extends keyof HTMLElementTagNameMap>(tag: K, className: string, text = ""): HTMLElementTagNameMap[K] {
	const node = document.createElement(tag);
	node.className = className;
	node.textContent = text;
	return node;
}

function showResult(title: string, checks: [State, string, string?][], raw: unknown): void {
	element("result").hidden = false;
	element("result-title").textContent = title;
	element("checks").replaceChildren(
		...checks.map(([state, label, detail]) => {
			const item = make("li", state);
			item.append(make("span", "mark", state === "passed" ? "✓" : state === "failed" ? "✗" : "•"));
			const text = make("span", "", label);
			if (detail) text.append(make("span", "detail", detail));
			item.append(text);
			return item;
		}),
	);
	element("raw").textContent = JSON.stringify(raw, null, 2);
	element("result").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function failure(error: unknown): [State, string, string?] {
	if (error instanceof WebAuthnError) return ["failed", failures[error.code] ?? "Verification failed", error.message];
	if (error instanceof DOMException && error.name === "NotAllowedError")
		return [
			"failed",
			"The request was cancelled, timed out or refused",
			"Authenticators also refuse when they can not do what was asked, such as verifying the user or storing a discoverable credential.",
		];
	if (error instanceof DOMException && error.name === "InvalidStateError") return ["failed", "This authenticator already has a credential for this user"];
	return ["failed", "Something went wrong", error instanceof Error ? error.message : String(error)];
}

function sharedChecks(origin: string | undefined, userVerified: boolean): [State, string, string?][] {
	return [
		["passed", "The origin is allowed", origin],
		["passed", "The challenge matches"],
		["passed", `The credential belongs to ${site.rpId}`],
		["passed", "The user was present"],
		[
			userVerified ? "passed" : "info",
			userVerified ? "The user was verified" : "The user was not verified",
			userVerified ? "PIN, fingerprint or face" : "Only a touch or tap",
		],
	];
}

function backupCheck(backupEligible: boolean, backedUp: boolean): [State, string, string?] {
	if (!backupEligible) return ["info", "Bound to this authenticator", "The private key can not leave it"];
	return ["info", backedUp ? "Synced passkey" : "Can be synced", backedUp ? "Backed up by the provider" : "Not backed up yet"];
}

async function busy(form: HTMLFormElement, work: () => Promise<void>): Promise<void> {
	const button = form.querySelector("button")!;
	button.disabled = true;
	try {
		await work();
	} finally {
		button.disabled = false;
	}
}

registerForm.addEventListener("submit", (event) => {
	event.preventDefault();
	void busy(registerForm, async () => {
		const data = new FormData(registerForm);
		const username = String(data.get("username")).trim();
		const userVerification = data.get("userVerification") as UserVerification;
		const residentKey = data.get("residentKey") as ResidentKey;
		const attachment = data.get("attachment") as "" | "platform" | "cross-platform";
		const saved = load();
		const mine = saved.filter((credential) => credential.username === username);
		const userHandle = mine[0]?.userHandle ?? base64url(crypto.getRandomValues(new Uint8Array(16)));

		const { options, challenge } = site.registrationOptions({
			user: { id: userHandle, name: username, displayName: username },
			excludeCredentials: mine.map(({ id, transports }) => ({ id, transports })),
			userVerification,
			residentKey,
			...(attachment ? { authenticatorAttachment: attachment } : {}),
		});

		let response;
		let credential: Credential;
		try {
			response = await register(options);
			credential = await site.verifyRegistration(response, { challenge, userVerification });
		} catch (error) {
			return showResult("Registration failed", [failure(error)], { options, response });
		}

		store([
			...saved,
			{
				id: credential.id,
				publicKey: credential.publicKey,
				algorithm: credential.algorithm,
				signCount: credential.signCount,
				transports: credential.transports,
				username,
				userHandle,
				created: new Date().toISOString(),
			},
		]);

		showResult(
			"Registered",
			[
				["passed", "The response is a valid public key credential"],
				...sharedChecks(clientData(response.response.clientDataJSON).origin, credential.userVerified),
				["info", "Algorithm", algorithmNames.get(credential.algorithm) ?? String(credential.algorithm)],
				["info", "Authenticator model (AAGUID)", credential.aaguid === ZERO_AAGUID ? "Not shared by the authenticator" : credential.aaguid],
				backupCheck(credential.backupEligible, credential.backedUp),
				["info", "Transports", credential.transports.length > 0 ? credential.transports.join(", ") : "Not reported"],
				["info", "Credential id", credential.id],
			],
			{ options, response, credential },
		);
	});
});

signInForm.addEventListener("submit", (event) => {
	event.preventDefault();
	void busy(signInForm, async () => {
		const data = new FormData(signInForm);
		const chosen = String(data.get("credential") ?? "");
		const userVerification = data.get("userVerification") as UserVerification;
		const saved = load();
		const picked = saved.find((credential) => credential.id === chosen);

		const { options, challenge } = site.authenticationOptions({
			allowCredentials: picked ? [{ id: picked.id, transports: picked.transports }] : [],
			userVerification,
		});

		let response;
		try {
			response = await authenticate(options);
		} catch (error) {
			return showResult("Sign in failed", [failure(error)], { options });
		}

		const stored = saved.find((credential) => credential.id === response.rawId);
		if (!stored) {
			return showResult(
				"Sign in failed",
				[["failed", "This credential is not saved on this page", "It was registered somewhere else, or this page forgot it."]],
				{ options, response },
			);
		}

		try {
			const result = await site.verifyAuthentication(response, { challenge, credential: stored, userVerification, userHandle: stored.userHandle });
			store(saved.map((credential) => (credential.id === stored.id ? { ...credential, signCount: result.signCount } : credential)));

			showResult(
				`Signed in as ${stored.username}`,
				[
					["passed", "The signature is valid", `${algorithmNames.get(stored.algorithm) ?? stored.algorithm} key ${shortId(stored.id)}`],
					...sharedChecks(clientData(response.response.clientDataJSON).origin, result.userVerified),
					[
						"passed",
						"The signature counter is fine",
						result.signCount === 0 && stored.signCount === 0 ? "Not used by this authenticator" : `${stored.signCount} → ${result.signCount}`,
					],
					["info", "User handle", response.response.userHandle ? "Returned, so the passkey is discoverable" : "Not returned"],
				],
				{ options, response, result },
			);
		} catch (error) {
			showResult("Sign in failed", [failure(error)], { options, response });
		}
	});
});

function renderSaved(): void {
	const saved = load();
	element("empty").hidden = saved.length > 0;

	element("saved").replaceChildren(
		...saved.map((credential) => {
			const item = make("li", "");
			const text = make("span", "", credential.username);
			text.append(
				make(
					"span",
					"detail",
					`${algorithmNames.get(credential.algorithm) ?? credential.algorithm} | ${shortId(credential.id)} | ${new Date(credential.created).toLocaleString()}`,
				),
			);
			const forget = make("button", "secondary", "Forget");
			forget.type = "button";
			forget.title = "Removes it from this page only. Delete the passkey itself in your device or password manager settings.";
			forget.addEventListener("click", () => store(load().filter((other) => other.id !== credential.id)));
			item.append(text, forget);
			return item;
		}),
	);

	const select = signInForm.elements.namedItem("credential") as HTMLSelectElement;
	const previous = select.value;
	select.replaceChildren(
		make("option", "", "Any passkey for this site"),
		...saved.map((credential) => Object.assign(make("option", "", `${credential.username} (${shortId(credential.id)})`), { value: credential.id })),
	);
	(select.options[0] as HTMLOptionElement).value = "";
	select.value = saved.some((credential) => credential.id === previous) ? previous : "";
}

(registerForm.elements.namedItem("username") as HTMLInputElement).value = `tester${Math.floor(Math.random() * 9000) + 1000}`;
renderSaved();

if (!isSupported()) {
	element("unsupported").hidden = false;
	document.querySelectorAll<HTMLButtonElement>("form button").forEach((button) => (button.disabled = true));
}
