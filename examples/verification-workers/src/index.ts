// Copyright 2025 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import {
	HTTP_MESSAGE_SIGNATURES_DIRECTORY,
	SignatureAgentCard,
	jwkToKeyID,
	listSignatures,
	type SignatureAgentEntry,
	type WebBotJsonWebKey,
	parseRegistry,
	parseSignatureAgentCard,
	sign,
	verify,
	type WebBotSigner,
	type WebBotVerifier,
} from "web-bot-auth";
import { signerFromJWK, verifierFromJWK } from "web-bot-auth/crypto";
import {
	appendSignature,
	component,
	createSignature,
	verifySignature as verifyMessageSignature,
	type FieldOccurrence,
	type RequestDescriptor,
	type ResponseDescriptor,
} from "http-message-sig";
import { parseDictionary } from "structured-headers";
import { generateDebugHTML } from "./debug-html";
import { invalidHTML, neutralHTML, validHTML } from "./index-html";
import { proxyDirectoryRequest, readTextWithLimit } from "./proxy-directory";
import ed25519Jwk from "../../rfc9421-keys/ed25519.json" with { type: "json" };
import mldsa44Jwk from "../../rfc9421-keys/mldsa44.json" with { type: "json" };

const DIRECTORY_MEDIA_TYPE =
	"application/http-message-signatures-directory+json";

type DirectoryKey = WebBotJsonWebKey & {
	readonly kid: string;
	readonly nbf: number;
};

interface Directory {
	readonly keys: readonly DirectoryKey[];
}

function errorMessage(error: unknown): string {
	if (!(error instanceof Error)) return String(error);
	return error.cause === undefined
		? error.message
		: `${error.message}: ${errorMessage(error.cause)}`;
}

let signersPromise: Promise<readonly [WebBotSigner, WebBotSigner]> | undefined;
let exampleDirectoryPromise: Promise<Directory> | undefined;

function getExampleDirectory(): Promise<Directory> {
	return (exampleDirectoryPromise ??= (async () => {
		const [ed25519Signer, mldsa44Signer] = await getSigners();
		const nbf = new Date("2025-04-01").getTime();
		return {
			keys: [
				{
					kid: ed25519Signer.keyid,
					kty: ed25519Jwk.kty,
					crv: ed25519Jwk.crv,
					x: ed25519Jwk.x,
					nbf,
				},
				{
					kid: mldsa44Signer.keyid,
					kty: mldsa44Jwk.kty,
					alg: mldsa44Jwk.alg,
					pub: mldsa44Jwk.pub,
					nbf,
				},
			],
		};
	})());
}

function signatureAgentOrigin(env: Env): string {
	return new URL(env.SIGNATURE_AGENT).origin;
}

function getSignatureAgentCard(env: Env): SignatureAgentCard {
	const origin = signatureAgentOrigin(env);
	return parseSignatureAgentCard({
		client_id: `${origin}/signature-agent-card`,
		client_name: "Example Bot",
		client_uri: origin,
		logo_uri: `${origin}/favicon.png`,
		contacts: [],
		jwks_uri: `${origin}${HTTP_MESSAGE_SIGNATURES_DIRECTORY}`,
		ips_uri: `${origin}/ips.json`,
		web_bot_auth: {
			"expected-user-agent": "Mozilla/5.0 ExampleBot",
			"rfc9309-product-token": "ExampleBot",
			"rfc9309-compliance": true,
			trigger: "fetcher",
			purpose: "example",
			"rate-control": "429",
		},
	});
}

function registryResponse(env: Env): Response {
	const registry = `${signatureAgentOrigin(env)}/signature-agent-card\n`;
	parseRegistry(registry);
	return new Response(registry, { headers: { "content-type": "text/plain" } });
}

async function getSigner(): Promise<WebBotSigner> {
	const [ed25519Signer] = await getSigners();
	return ed25519Signer;
}

function getSigners(): Promise<readonly [WebBotSigner, WebBotSigner]> {
	return (signersPromise ??= Promise.all([
		signerFromJWK(ed25519Jwk),
		signerFromJWK(mldsa44Jwk),
	]));
}

async function serveExampleDirectory(request: Request): Promise<Response> {
	const directory = await getExampleDirectory();
	const response = new Response(JSON.stringify(directory), {
		headers: {
			"content-type": DIRECTORY_MEDIA_TYPE,
		},
	});
	const signedHeaders = await signDirectoryResponse(
		request,
		response,
		await getSigners()
	);
	response.headers.set("Signature", signedHeaders.signature);
	response.headers.set("Signature-Input", signedHeaders.signatureInput);
	return response;
}

async function fetchSelfResource(
	url: URL,
	env: Env
): Promise<Response | undefined> {
	if (url.origin !== signatureAgentOrigin(env)) return undefined;
	if (url.pathname === HTTP_MESSAGE_SIGNATURES_DIRECTORY) {
		return serveExampleDirectory(new Request(url.href));
	}
	if (url.pathname === "/signature-agent-card") {
		return Response.json(getSignatureAgentCard(env));
	}
	return new Response("Not Found", { status: 404 });
}

async function fetchResource(uri: string, env: Env): Promise<Response> {
	const url = new URL(uri);
	if (
		url.protocol !== "https:" ||
		url.port !== "" ||
		url.username ||
		url.password ||
		url.hash
	) {
		throw new Error(
			"discovery requires HTTPS without custom port, credentials, or fragment"
		);
	}
	// Avoid same-zone Worker loopback (HTTP 522 in production) when discovering our own origin.
	const local = await fetchSelfResource(url, env);
	if (local !== undefined) return local;
	return fetch(uri, { redirect: "manual", signal: AbortSignal.timeout(5_000) });
}

async function readResource(response: Response): Promise<string> {
	if (response.status !== 200) {
		await response.body?.cancel();
		throw new Error(`discovery returned HTTP ${response.status}`);
	}
	return readTextWithLimit(response, 64_000);
}

interface FeatureCheck {
	readonly supported: boolean;
	readonly reason?: string;
}

interface DirectoryTrace {
	readonly url: string;
	readonly well_known: boolean;
	readonly features: {
		readonly media_type: FeatureCheck & { readonly value?: string };
		readonly content_digest: FeatureCheck;
		readonly proof_of_possession: FeatureCheck;
		readonly kid_matches_thumbprint: FeatureCheck;
	};
	readonly keys: readonly {
		readonly thumbprint?: string;
		readonly algorithm?: string;
		readonly kid?: string;
		readonly kid_matches_thumbprint?: boolean;
	}[];
}

async function inspectDirectory(
	targetUrl: string,
	response: Response,
	body: string,
	keys: readonly WebBotJsonWebKey[],
	keyid?: string
): Promise<DirectoryTrace> {
	const wellKnown =
		new URL(targetUrl).pathname === HTTP_MESSAGE_SIGNATURES_DIRECTORY;
	const rawMediaType = response.headers.get("content-type") ?? undefined;
	const mediaType = rawMediaType?.split(";", 1)[0]?.trim().toLowerCase();
	const mediaTypeSupported = mediaType === DIRECTORY_MEDIA_TYPE;

	const verifiers = new Map<string, WebBotVerifier>();
	const inspectedKeys: DirectoryTrace["keys"][number][] = [];
	let kidMismatch = false;
	for (const key of keys) {
		const thumbprint = await jwkToKeyID(
			key,
			(data) => crypto.subtle.digest("SHA-256", data),
			(hash) => base64Url(new Uint8Array(hash))
		).catch(() => undefined);
		const verifier = await verifierFromJWK(key).catch(() => undefined);
		if (verifier !== undefined) verifiers.set(verifier.keyid, verifier);
		const kid =
			"kid" in key && typeof key.kid === "string" ? key.kid : undefined;
		const matches =
			kid !== undefined && thumbprint !== undefined
				? kid === thumbprint
				: undefined;
		if (kid !== undefined && matches !== true) kidMismatch = true;
		inspectedKeys.push({
			thumbprint,
			algorithm: verifier?.algorithm,
			kid,
			kid_matches_thumbprint: matches,
		});
	}

	let contentDigest: FeatureCheck;
	const rawDigest = response.headers.get("content-digest");
	if (rawDigest === null || rawDigest.trim() === "") {
		contentDigest = {
			supported: false,
			reason: "missing Content-Digest header",
		};
	} else {
		try {
			const advertised = parseDictionary(rawDigest).get("sha-256")?.[0];
			const digest = await crypto.subtle.digest(
				"SHA-256",
				new TextEncoder().encode(body)
			);
			contentDigest =
				advertised instanceof ArrayBuffer &&
				base64(new Uint8Array(advertised)) === base64(new Uint8Array(digest))
					? { supported: true }
					: { supported: false, reason: "Content-Digest sha-256 mismatch" };
		} catch (e) {
			contentDigest = { supported: false, reason: errorMessage(e) };
		}
	}

	let proof: FeatureCheck;
	const rawSigInput = response.headers.get("signature-input");
	if (rawSigInput === null || rawSigInput.trim() === "") {
		proof = { supported: false, reason: "missing Signature-Input header" };
	} else {
		try {
			const entries = [...parseDictionary(rawSigInput)].filter(
				([, [, params]]) =>
					params.get("tag") === "http-message-signatures-directory" &&
					(keyid === undefined || params.get("keyid") === keyid)
			);
			if (entries.length === 0) {
				proof = {
					supported: false,
					reason: "missing http-message-signatures-directory proof",
				};
			} else {
				for (const [label, [, params]] of entries) {
					const proofKeyId = params.get("keyid");
					const verifier =
						typeof proofKeyId === "string"
							? verifiers.get(proofKeyId)
							: undefined;
					if (verifier === undefined) {
						throw new Error(`unknown proof keyid ${String(proofKeyId)}`);
					}
					await verifyMessageSignature(
						{
							kind: "response",
							status: response.status,
							fields: fields(response.headers),
							request: {
								kind: "request",
								method: "GET",
								targetUri: targetUrl,
								fields: [],
							},
						},
						{
							label,
							policy: {
								algorithms: [verifier.algorithm],
								requiredComponents: [
									component("@authority", { req: true }),
									"content-digest",
								],
								requiredParameters: ["created", "expires", "keyid", "tag"],
								validate: ({ parameters }) =>
									parameters.tag === "http-message-signatures-directory",
							},
							resolveVerifier: () => verifier,
						}
					);
				}
				proof = { supported: true };
			}
		} catch (e) {
			proof = { supported: false, reason: errorMessage(e) };
		}
	}

	return {
		url: targetUrl,
		well_known: wellKnown,
		features: {
			media_type: {
				supported: mediaTypeSupported,
				value: rawMediaType,
				...(mediaTypeSupported
					? {}
					: { reason: `expected ${DIRECTORY_MEDIA_TYPE}` }),
			},
			content_digest: contentDigest,
			proof_of_possession: proof,
			kid_matches_thumbprint: kidMismatch
				? { supported: false, reason: "JWK kid does not match thumbprint" }
				: { supported: true },
		},
		keys: inspectedKeys,
	};
}

async function fetchDirectory(
	entry: SignatureAgentEntry,
	keyid: string,
	env: Env,
	onDirectory?: (trace: DirectoryTrace) => void
) {
	let uri = entry.uri;
	if (entry.type === "cimd") {
		const card = parseSignatureAgentCard(
			JSON.parse(await readResource(await fetchResource(uri, env))),
			uri
		);
		if (card.jwks !== undefined) return resolveVerifier(card.jwks, keyid);
		if (card.jwks_uri === undefined) throw new Error("card has no keys");
		uri = card.jwks_uri;
	}
	const target = new URL(uri);
	const inferDirectory = entry.type === undefined && target.pathname === "/";
	if (inferDirectory) {
		target.pathname = HTTP_MESSAGE_SIGNATURES_DIRECTORY;
		target.search = "";
	}
	let response = await fetchResource(target.href, env);
	// Only absence permits fallback; a present directory must pass validation.
	if (inferDirectory && (response.status === 404 || response.status === 410)) {
		await response.body?.cancel();
		target.href = uri;
		response = await fetchResource(uri, env);
	}
	const body = await readResource(response);
	const wellKnown = target.pathname === HTTP_MESSAGE_SIGNATURES_DIRECTORY;
	if (
		wellKnown &&
		response.headers
			.get("content-type")
			?.split(";", 1)[0]
			?.trim()
			.toLowerCase() !== DIRECTORY_MEDIA_TYPE
	) {
		throw new Error("invalid well-known directory media type");
	}
	const { jwks } = parseSignatureAgentCard({ jwks: JSON.parse(body) });
	if (jwks === undefined) throw new Error("directory has no keys");
	// Keep /v0/api/verify relaxed for pre-protocol-01 directories; /v0/api/debug reports full checks.
	if (onDirectory !== undefined) {
		onDirectory(
			await inspectDirectory(target.href, response, body, jwks.keys, keyid)
		);
	}
	return resolveVerifier(jwks, keyid);
}

async function resolveVerifier(
	directory: { readonly keys: readonly WebBotJsonWebKey[] },
	keyid: string
) {
	if (directory.keys.length > 100)
		throw new Error("directory contains too many keys");
	for (const key of directory.keys) {
		try {
			const thumbprint = await jwkToKeyID(
				key,
				(data) => crypto.subtle.digest("SHA-256", data),
				(hash) => base64Url(new Uint8Array(hash))
			);
			if (thumbprint !== keyid) continue;
			const verifier = await verifierFromJWK(key);
			if (verifier.keyid === keyid) return verifier;
		} catch {
			continue;
		}
	}
	return undefined;
}

function fields(headers: Headers): FieldOccurrence[] {
	const output: FieldOccurrence[] = [];
	headers.forEach((value, name) => output.push({ name, value }));
	return output;
}

function base64(bytes: Uint8Array): string {
	return btoa(String.fromCharCode(...bytes));
}

function base64Url(bytes: Uint8Array): string {
	return base64(bytes)
		.replaceAll("+", "-")
		.replaceAll("/", "_")
		.replace(/=+$/, "");
}

async function signDirectoryResponse(
	request: Request,
	response: Response,
	signers: readonly WebBotSigner[]
) {
	const digest = await crypto.subtle.digest(
		"SHA-256",
		await response.clone().arrayBuffer()
	);
	response.headers.set(
		"content-digest",
		`sha-256=:${base64(new Uint8Array(digest))}:`
	);
	const requestDescriptor: RequestDescriptor = {
		kind: "request",
		method: request.method,
		targetUri: request.url,
		fields: fields(request.headers),
	};
	const responseDescriptor: ResponseDescriptor = {
		kind: "response",
		status: response.status,
		fields: fields(response.headers),
		request: requestDescriptor,
	};
	const created = Math.floor(Date.now() / 1000);
	let headers = new Headers(response.headers);
	for (const [index, signer] of signers.entries()) {
		const signed = await createSignature(responseDescriptor, {
			label: `binding${index}`,
			signer,
			components: [component("@authority", { req: true }), "content-digest"],
			parameters: {
				created,
				expires: created + 300,
				keyid: signer.keyid,
				alg: signer.algorithm,
				tag: "http-message-signatures-directory",
			},
		});
		headers = appendSignature(headers, signed);
	}
	return {
		signature: headers.get("signature") ?? "",
		signatureInput: headers.get("signature-input") ?? "",
	};
}

const SignatureValidationStatus = {
	NEUTRAL: "neutral",
	INVALID: (message?: string) => `invalid${message ? `: ${message}` : ""}`,
	VALID: "valid",
} as const;
type SignatureValidationStatus = string;

async function verifySignature(
	request: Request,
	env: Env
): Promise<SignatureValidationStatus> {
	if (request.headers.get("Signature") === null) {
		return SignatureValidationStatus.NEUTRAL;
	}

	let verified: { readonly label: string; readonly algorithm: string };
	try {
		verified = await verify(request, {
			async resolver(candidate) {
				const entry = candidate.signatureAgent;
				return entry === undefined
					? resolveVerifier(await getExampleDirectory(), candidate.keyid)
					: fetchDirectory(entry, candidate.keyid, env);
			},
		});
	} catch (e) {
		return SignatureValidationStatus.INVALID(errorMessage(e));
	}

	console.log(
		`Signature verified successfully (${verified.label}:${verified.algorithm})`
	);
	const signatureAgent = request.headers.get("Signature-Agent");
	if (signatureAgent !== null) {
		console.log(`Signature-Agent: "${signatureAgent}"`);
	}

	return SignatureValidationStatus.VALID;
}

async function debugVerify(request: Request, env: Env): Promise<Response> {
	if (request.headers.get("Signature") === null) {
		return Response.json({ status: "neutral", request: { signatures: [] } });
	}
	let signatures: ReturnType<typeof listSignatures> = [];
	try {
		signatures = listSignatures(request);
	} catch {
		signatures = [];
	}
	let directory: DirectoryTrace | undefined;
	try {
		const verified = await verify(request, {
			async resolver(candidate) {
				const entry = candidate.signatureAgent;
				return entry === undefined
					? resolveVerifier(await getExampleDirectory(), candidate.keyid)
					: fetchDirectory(entry, candidate.keyid, env, (trace) => {
							directory = trace;
						});
			},
		});
		return Response.json({
			status: "valid",
			request: {
				label: verified.label,
				algorithm: verified.algorithm,
				keyid: verified.keyid,
				...(verified.signatureAgent !== undefined
					? { signature_agent: verified.signatureAgent }
					: {}),
				signatures,
			},
			...(directory !== undefined ? { directory } : {}),
		});
	} catch (e) {
		return Response.json({
			status: "invalid",
			error: errorMessage(e),
			request: { signatures },
			...(directory !== undefined ? { directory } : {}),
		});
	}
}

export default {
	async fetch(request, env, ctx): Promise<Response> {
		void ctx;
		const url = new URL(request.url);

		if (url.pathname.startsWith("/debug")) {
			return new Response(generateDebugHTML(env.TURNSTILE_SITE_KEY ?? ""), {
				headers: { "content-type": "text/html; charset=utf-8" },
			});
		}

		if (url.pathname.startsWith("/v0/api/verify")) {
			const status = await verifySignature(request, env);
			return new Response(status);
		}

		if (url.pathname.startsWith("/v0/api/debug")) {
			return debugVerify(request, env);
		}

		if (url.pathname === "/v0/api/proxy-directory") {
			return proxyDirectoryRequest(request, env, {
				fetchSelfResource,
				inspectDirectory,
			});
		}

		if (url.pathname.startsWith(HTTP_MESSAGE_SIGNATURES_DIRECTORY)) {
			return serveExampleDirectory(request);
		}

		if (url.pathname === "/signature-agent-card") {
			return Response.json(getSignatureAgentCard(env));
		}

		if (url.pathname === "/test-registry.txt") {
			return registryResponse(env);
		}

		if (url.pathname === "/ips.json") {
			return env.ASSETS.fetch(request);
		}

		const status = await verifySignature(request, env);
		switch (status) {
			case SignatureValidationStatus.NEUTRAL:
				return new Response(neutralHTML, {
					headers: { "content-type": "text/html; charset=utf-8" },
				});
			case SignatureValidationStatus.VALID:
				return new Response(validHTML, {
					headers: { "content-type": "text/html; charset=utf-8" },
				});
			default:
				return new Response(invalidHTML, {
					headers: { "content-type": "text/html; charset=utf-8" },
				});
		}
	},
	// On a schedule, send a web-bot-auth signed request to a target endpoint
	async scheduled(ctx, env, ectx) {
		void ectx;
		const headers = {
			"Signature-Agent": `sig1="${signatureAgentOrigin(env)}${HTTP_MESSAGE_SIGNATURES_DIRECTORY}"`,
		};
		const request = new Request(env.TARGET_URL, { headers });
		const created = new Date(ctx.scheduledTime);
		const expires = new Date(created.getTime() + 300_000);
		const signedHeaders = await sign(request, {
			signer: await getSigner(),
			created,
			expires,
		});
		await fetch(
			new Request(request.url, {
				headers: {
					Signature: signedHeaders.signature,
					"Signature-Input": signedHeaders.signatureInput,
					...headers,
				},
			})
		);
	},
} satisfies ExportedHandler<Env>;
