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

// test/index.spec.ts
import {
	env,
	createExecutionContext,
	waitOnExecutionContext,
	SELF,
} from "cloudflare:test";
import { afterEach, describe, it, expect, vi } from "vite-plus/test";
import { appendSignature } from "http-message-sig";
import { sign } from "web-bot-auth";
import { signerFromJWK, verifierFromJWK } from "web-bot-auth/crypto";
import worker from "../src/index";
import jwk from "../../rfc9421-keys/ed25519.json" with { type: "json" };
import mldsa44Jwk from "../../rfc9421-keys/mldsa44.json" with { type: "json" };
import draftVectors from "./draft-ietf-webbotauth-httpsig-protocol-01.json" with { type: "json" };

// For now, you'll need to do something like this to get a correctly-typed
// `Request` to pass to `worker.fetch()`.
const IncomingRequest = Request<unknown, IncomingRequestCfProperties>;

const sampleURL = "https://example.com";
const signatureAgentOrigin = new URL(env.SIGNATURE_AGENT).origin;
const remoteAgentOrigin = "https://agent.example";
const proxyURL = `${sampleURL}/v0/api/proxy-directory`;
const directoryURL = `${sampleURL}/.well-known/http-message-signatures-directory`;
const turnstileVerifyURL =
	"https://challenges.cloudflare.com/turnstile/v0/siteverify";

const validatorHeaders = {
	"CF-Connecting-IP": "192.0.2.1",
	Origin: sampleURL,
};

function validatorRequest(
	body: Record<string, string>
): InstanceType<typeof IncomingRequest> {
	const formData = new FormData();
	for (const [name, value] of Object.entries(body)) {
		formData.append(name, value);
	}
	return new IncomingRequest(proxyURL, {
		body: formData,
		headers: validatorHeaders,
		method: "POST",
	});
}

function mockedFetch(targetResponse: Response): ReturnType<typeof vi.fn> {
	return vi.fn((input: RequestInfo | URL) => {
		const url = input instanceof Request ? input.url : input.toString();
		if (url === turnstileVerifyURL) {
			return Promise.resolve(Response.json({ success: true }));
		}
		return Promise.resolve(targetResponse.clone());
	});
}

async function fetchValidator(body: Record<string, string>): Promise<Response> {
	const ctx = createExecutionContext();
	const response = await worker.fetch(validatorRequest(body), env, ctx);
	await waitOnExecutionContext(ctx);
	return response;
}

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
	vi.useRealTimers();
});

it("signs and verifies with Ed25519 JWKs labeled Ed25519", async () => {
	const { kty, crv, x } = jwk;
	const signer = await signerFromJWK({ ...jwk, alg: "Ed25519" });
	const verifier = await verifierFromJWK({ kty, crv, x, alg: "Ed25519" });
	const data = new TextEncoder().encode("test message");
	expect(await verifier.verify(data, await signer.sign(data))).toBe(true);
});

describe("/ endpoint", () => {
	it("responds with HTTP 200", async () => {
		const request = new IncomingRequest(sampleURL);
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);
		expect(response.status).toEqual(200);
	});

	it("does not render the directory validator", async () => {
		const request = new IncomingRequest(sampleURL);
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);

		expect(await response.text()).not.toContain("directory-validator");
	});
});

describe("/debug endpoint", () => {
	it("responds with HTML", async () => {
		const request = new Request(`${sampleURL}/debug`);
		const response = await SELF.fetch(request);

		expect(response.status).toEqual(200);
		expect(response.headers.get("content-type")).toContain("text/html");
	});

	it("renders directory validation tools", async () => {
		const request = new Request(`${sampleURL}/debug`);
		const response = await SELF.fetch(request);
		const body = await response.text();

		expect(body).toContain("directory-validator");
		expect(body).toContain("Validate key directory");
		expect(body).toContain(
			"URL path must end with <code>/.well-known/http-message-signatures-directory</code>"
		);
		expect(body).toContain("Fetched directory");
		expect(body).toContain("fillJWK(key)");
		expect(body).not.toContain('data-sitekey=""');
	});

	it("renders section fragment tooling", async () => {
		const request = new Request(`${sampleURL}/debug`);
		const response = await SELF.fetch(request);
		const body = await response.text();

		expect(body).toContain("section-link");
		expect(body).toContain('data-section="validate-directory"');
		expect(body).toContain('data-section="get-jwk-keyid"');
		expect(body).toContain('data-section="verify-request-headers"');
		expect(body).toContain("fragmentParams");
		expect(body).toContain('prefill("key-id-jwk", "key-id-jwk")');
		expect(body).toContain('prefill("signature-jwk", "signature-jwk")');
		expect(body).toContain('prefill("key-id-jwk", "jwk")');
		expect(body).toContain('prefill("signature-jwk", "jwk")');
		expect(body).toContain('["section", section]');
		expect(body).toContain('["key-id-jwk", formValue("key-id-jwk")]');
		expect(body).toContain('["signature-jwk", formValue("signature-jwk")]');
		expect(body).toContain("currentSectionURL");
		expect(body).toContain("updateSectionLink");
		expect(body).toContain('link.addEventListener("pointerenter"');
		expect(body).toContain('link.addEventListener("focus"');
		expect(body).toContain("url.hash = params.toString()");
		expect(body).toContain("history.pushState");
	});

	it("renders JWK keyid tools", async () => {
		const request = new Request(`${sampleURL}/debug`);
		const response = await SELF.fetch(request);
		const body = await response.text();

		expect(body).toContain("Get JWK keyid");
		expect(body).toContain("key-id-calculator");
		expect(body).toContain("computeJWKKeyID");
		expect(body).toContain("signatureJWK.value");
	});

	it("renders signature header placeholders", async () => {
		const request = new Request(`${sampleURL}/debug`);
		const response = await SELF.fetch(request);
		const body = await response.text();

		expect(body).toContain("Verify request headers");
		expect(body).toContain("signature-jwk");
		expect(body).not.toContain("signature-directory-url");
		expect(body).toContain("Method");
		expect(body).toContain("URL");
		expect(body).toContain("Signature");
		expect(body).toContain("Signature-Agent");
		expect(body).toContain("Signature-Input");
		expect(body).toContain("Accepted forms:");
		expect(body).toContain('&lt;label&gt;="&lt;url&gt;";type=cimd');
		expect(body).toContain('parts.join("\\n")');
		expect(body).toContain('warnings.push("signature has expired")');
		expect(body).toContain(
			'appendMessagesTo(signatureResult, "Warnings", verification.warnings)'
		);
	});
});

describe("/.well-known/http-message-signatures-directory endpoint", () => {
	it("responds with a signed directory", async () => {
		const request = new IncomingRequest(directoryURL);
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);

		expect(response.status).toEqual(200);
		expect(response.headers.get("content-type")).toContain(
			"application/http-message-signatures-directory+json"
		);
		expect(response.headers.get("Signature")).toBeTruthy();
		expect(response.headers.get("Signature-Input")).toBeTruthy();
		const body = await response.json<{
			keys: { kty: string; alg?: string; crv?: string }[];
		}>();
		expect("purpose" in body).toBe(false);
		expect(body.keys).toHaveLength(2);
		expect(body.keys.map((key) => key.kty)).toEqual(["OKP", "AKP"]);
		expect(response.headers.get("Signature-Input")).toContain('alg="ed25519"');
		expect(response.headers.get("Signature-Input")).toContain(
			'alg="ml-dsa-44"'
		);
	});
});

describe("/v0/api/verify endpoint", () => {
	it.each(["origin", "legacy", "directory", "cimd", "missing proof"])(
		"validates %s discovery",
		async (kind) => {
			const uri = `${remoteAgentOrigin}/.well-known/http-message-signatures-directory`;
			const directory = await worker.fetch(
				new IncomingRequest(uri),
				env,
				createExecutionContext()
			);
			if (kind === "missing proof") {
				directory.headers.delete("Content-Digest");
				directory.headers.delete("Signature");
				directory.headers.delete("Signature-Input");
			}
			const fetch = vi.fn(async () => directory.clone());
			if (kind === "cimd")
				fetch.mockResolvedValueOnce(
					Response.json({ client_id: remoteAgentOrigin, jwks_uri: uri })
				);
			vi.stubGlobal("fetch", fetch);
			const agent =
				kind === "legacy"
					? `"${remoteAgentOrigin}"`
					: `sig1="${kind === "directory" ? uri : remoteAgentOrigin}"${kind === "cimd" ? ";type=cimd" : ""}`;
			const request = new IncomingRequest(`${sampleURL}/v0/api/verify`, {
				headers: { "Signature-Agent": agent },
			});
			const fields = await sign(request, {
				expires: new Date(Date.now() + 300_000),
				signer: await signerFromJWK(jwk),
			});
			request.headers.set("Signature", fields.signature);
			request.headers.set("Signature-Input", fields.signatureInput);
			const response = await worker.fetch(
				request,
				env,
				createExecutionContext()
			);
			expect(await response.text()).toBe("valid");
			expect(fetch).toHaveBeenCalledTimes(kind === "cimd" ? 2 : 1);
			expect(fetch).toHaveBeenLastCalledWith(
				uri,
				expect.objectContaining({ redirect: "manual" })
			);
		}
	);

	it("resolves self-origin Signature-Agent without a network fetch", async () => {
		const fetch = vi.fn(() => {
			throw new Error("unexpected network fetch");
		});
		vi.stubGlobal("fetch", fetch);
		const signer = await signerFromJWK(jwk);
		for (const agent of [
			`sig1="${signatureAgentOrigin}"`,
			`"${signatureAgentOrigin}"`,
		]) {
			const req = new IncomingRequest(`${sampleURL}/v0/api/verify`, {
				headers: { "Signature-Agent": agent },
			});
			const fields = await sign(req, {
				expires: new Date(Date.now() + 300_000),
				signer,
			});
			req.headers.set("Signature", fields.signature);
			req.headers.set("Signature-Input", fields.signatureInput);
			const res = await worker.fetch(req, env, createExecutionContext());
			expect(await res.text()).toBe("valid");
		}
		expect(fetch).not.toHaveBeenCalled();
	});

	it.each([
		[remoteAgentOrigin, 404, "valid", 2],
		[remoteAgentOrigin, 200, "invalid", 1],
		[remoteAgentOrigin, 503, "invalid", 1],
		[`${remoteAgentOrigin}/jwks.json`, 200, "valid", 1],
	])("resolves %s with HTTP %s", async (uri, status, expected, calls) => {
		const request = new IncomingRequest(`${sampleURL}/v0/api/verify`, {
			headers: {
				"Signature-Agent": `sig1="${uri}"`,
			},
		});
		const fields = await sign(request, {
			expires: new Date(Date.now() + 300_000),
			signer: await signerFromJWK(jwk),
		});
		request.headers.set("Signature", fields.signature);
		request.headers.set("Signature-Input", fields.signatureInput);
		const keys = { keys: [{ ...jwk, d: undefined, kid: "other" }] };
		const fetch = vi
			.fn(async () => Response.json(keys))
			.mockResolvedValueOnce(Response.json(keys, { status }));
		vi.stubGlobal("fetch", fetch);

		const response = await worker.fetch(request, env, createExecutionContext());
		expect((await response.text()).split(":")[0]).toBe(expected);
		expect(fetch).toHaveBeenCalledTimes(calls);
		if (calls === 2)
			expect(fetch).toHaveBeenLastCalledWith(
				uri,
				expect.objectContaining({ redirect: "manual" })
			);
	});

	// Ed25519 vectors from draft-ietf-webbotauth-httpsig-protocol-01,
	// Appendix E.2.1 (dictionary Signature-Agent) and E.2.2 (legacy sf-string).
	// They are signed outside this repo, so they catch a signature base that
	// sign() and verify() would otherwise agree on.
	it.each(draftVectors)("accepts the draft $name vector", async (vector) => {
		vi.useFakeTimers({ toFake: ["Date"] });
		vi.setSystemTime(new Date("2025-01-01T00:01:00Z"));
		const uri =
			"https://signature-agent.test/.well-known/http-message-signatures-directory";
		const directory = await worker.fetch(
			new IncomingRequest(uri),
			env,
			createExecutionContext()
		);
		const fetch = vi.fn(async () => directory.clone());
		vi.stubGlobal("fetch", fetch);

		const request = new IncomingRequest(`${sampleURL}/v0/api/verify`, {
			headers: {
				"Signature-Agent": vector.signature_agent,
				"Signature-Input": vector.signature_input,
				Signature: vector.signature,
			},
		});
		const response = await worker.fetch(request, env, createExecutionContext());

		expect(await response.text()).toBe("valid");
		expect(fetch).toHaveBeenCalledWith(
			uri,
			expect.objectContaining({ redirect: "manual" })
		);
	});

	it("accepts relaxed well-known directories and traces features in /v0/api/debug", async () => {
		const uri = `${remoteAgentOrigin}/.well-known/http-message-signatures-directory`;
		const signFor = async (path: string) => {
			const req = new IncomingRequest(`${sampleURL}${path}`, {
				headers: { "Signature-Agent": `sig1="${uri}"` },
			});
			const fields = await sign(req, {
				expires: new Date(Date.now() + 300_000),
				signer: await signerFromJWK(jwk),
			});
			req.headers.set("Signature", fields.signature);
			req.headers.set("Signature-Input", fields.signatureInput);
			return req;
		};

		const relaxed = Response.json(
			{ keys: [{ ...jwk, d: undefined, kid: "other" }] },
			{
				headers: {
					"content-type": "application/http-message-signatures-directory+json",
				},
			}
		);
		vi.stubGlobal(
			"fetch",
			vi.fn(async () => relaxed.clone())
		);

		const verifyRes = await worker.fetch(
			await signFor("/v0/api/verify"),
			env,
			createExecutionContext()
		);
		expect(await verifyRes.text()).toBe("valid");

		const relaxedDebug = await (
			await worker.fetch(
				await signFor("/v0/api/debug"),
				env,
				createExecutionContext()
			)
		).json<{
			status: string;
			directory: {
				features: Record<string, { supported: boolean; reason?: string }>;
			};
		}>();
		expect(relaxedDebug.status).toBe("valid");
		expect(relaxedDebug.directory.features.media_type.supported).toBe(true);
		expect(relaxedDebug.directory.features.content_digest.supported).toBe(
			false
		);
		expect(relaxedDebug.directory.features.proof_of_possession.supported).toBe(
			false
		);
		expect(
			relaxedDebug.directory.features.kid_matches_thumbprint.supported
		).toBe(false);

		const fullDir = await worker.fetch(
			new IncomingRequest(uri),
			env,
			createExecutionContext()
		);
		vi.stubGlobal(
			"fetch",
			vi.fn(async () => fullDir.clone())
		);
		const fullDebug = await (
			await worker.fetch(
				await signFor("/v0/api/debug"),
				env,
				createExecutionContext()
			)
		).json<{
			status: string;
			directory: {
				features: Record<string, { supported: boolean }>;
			};
		}>();
		expect(fullDebug.status).toBe("valid");
		expect(
			Object.values(fullDebug.directory.features).every((f) => f.supported)
		).toBe(true);
	});

	it("verifies ML-DSA-44 and prefers it over Ed25519 without fallback", async () => {
		const directory = await worker.fetch(
			new IncomingRequest(
				`${remoteAgentOrigin}/.well-known/http-message-signatures-directory`
			),
			env,
			createExecutionContext()
		);
		const fetch = vi.fn(async () => directory.clone());
		vi.stubGlobal("fetch", fetch);
		const verifyWith = (headers: Headers) =>
			worker
				.fetch(
					new IncomingRequest(`${sampleURL}/v0/api/verify`, { headers }),
					env,
					createExecutionContext()
				)
				.then((r) => r.text());
		const flip = (sig: string, label: string) =>
			sig.replace(
				new RegExp(`${label}=:([A-Za-z0-9+/])`),
				(_, ch: string) => `${label}=:${ch === "A" ? "B" : "A"}`
			);
		const expires = new Date(Date.now() + 300_000);
		const [edSigner, pqSigner] = await Promise.all([
			signerFromJWK(jwk),
			signerFromJWK(mldsa44Jwk),
		]);

		const pqReq = new IncomingRequest(`${sampleURL}/v0/api/verify`, {
			headers: { "Signature-Agent": `sig1="${remoteAgentOrigin}"` },
		});
		expect(
			await verifyWith(
				appendSignature(
					pqReq.headers,
					await sign(pqReq, { expires, signer: pqSigner })
				)
			)
		).toBe("valid");

		const dualReq = new IncomingRequest(`${sampleURL}/v0/api/verify`, {
			headers: {
				"Signature-Agent": `sig1="${remoteAgentOrigin}", sig2="${remoteAgentOrigin}"`,
			},
		});
		const headers = appendSignature(
			appendSignature(
				dualReq.headers,
				await sign(dualReq, { label: "sig1", expires, signer: edSigner })
			),
			await sign(dualReq, { label: "sig2", expires, signer: pqSigner })
		);
		expect(await verifyWith(headers)).toBe("valid");
		expect(fetch).toHaveBeenCalledTimes(2);

		const badEd = new Headers(headers);
		badEd.set("Signature", flip(headers.get("Signature") ?? "", "sig1"));
		expect(await verifyWith(badEd)).toBe("valid");

		const badPq = new Headers(headers);
		badPq.set("Signature", flip(headers.get("Signature") ?? "", "sig2"));
		expect(await verifyWith(badPq)).toContain("invalid:");
	});
});

describe("registry draft endpoints", () => {
	it("serves a signature-agent card", async () => {
		const response = await SELF.fetch(`${sampleURL}/signature-agent-card`);

		expect(response.status).toEqual(200);
		expect(response.headers.get("content-type")).toContain("application/json");
		expect(await response.json()).toMatchObject({
			jwks_uri: `${signatureAgentOrigin}/.well-known/http-message-signatures-directory`,
			ips_uri: `${signatureAgentOrigin}/ips.json`,
		});
	});

	it("serves a test registry", async () => {
		const response = await SELF.fetch(`${sampleURL}/test-registry.txt`);

		expect(response.status).toEqual(200);
		expect(await response.text()).toContain("/signature-agent-card");
	});

	it("serves a JAFAR IP list", async () => {
		const response = await SELF.fetch(`${sampleURL}/ips.json`);

		expect(response.status).toEqual(200);
	});
});

describe("/v0/api/proxy-directory endpoint", () => {
	it("rejects non-POST requests", async () => {
		const request = new IncomingRequest(proxyURL, {
			headers: validatorHeaders,
		});
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);

		expect(response.status).toEqual(405);
		expect(await response.json()).toEqual({
			error: "Method not allowed",
		});
	});

	it("requires same-origin requests", async () => {
		const fetch = vi.fn();
		vi.stubGlobal("fetch", fetch);
		const request = validatorRequest({
			url: directoryURL,
			"cf-turnstile-response": "token",
		});
		request.headers.set("Origin", "https://attacker.example");
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);

		expect(response.status).toEqual(400);
		expect(fetch).not.toHaveBeenCalled();
		expect(await response.json()).toEqual({ error: "Bad request" });
	});

	it("requires a Turnstile token", async () => {
		const response = await fetchValidator({ url: directoryURL });

		expect(response.status).toEqual(400);
		expect(await response.json()).toEqual({
			error: "Missing Turnstile token",
		});
	});

	it("rejects failed Turnstile verification", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn(() => Promise.resolve(Response.json({ success: false })))
		);

		const response = await fetchValidator({
			url: directoryURL,
			"cf-turnstile-response": "token",
		});

		expect(response.status).toEqual(403);
		expect(await response.json()).toEqual({
			error: "Turnstile verification failed",
		});
	});

	it("rejects custom target ports", async () => {
		const fetch = vi.fn();
		vi.stubGlobal("fetch", fetch);

		const response = await fetchValidator({
			url: "https://example.com:8443/.well-known/http-message-signatures-directory",
			"cf-turnstile-response": "token",
		});

		expect(response.status).toEqual(400);
		expect(fetch).not.toHaveBeenCalled();
		expect(await response.json()).toEqual({
			error: "Directory URL must not use a custom port",
		});
	});

	it("rejects target paths outside the directory endpoint", async () => {
		const fetch = vi.fn();
		vi.stubGlobal("fetch", fetch);

		const response = await fetchValidator({
			url: "https://example.com/.well-known/other",
			"cf-turnstile-response": "token",
		});

		expect(response.status).toEqual(400);
		expect(fetch).not.toHaveBeenCalled();
		expect(await response.json()).toEqual({
			error:
				"Directory URL path must end with /.well-known/http-message-signatures-directory",
		});
	});

	it("reports target fetch failures", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn((input: RequestInfo | URL) => {
				const url = input instanceof Request ? input.url : input.toString();
				if (url === turnstileVerifyURL) {
					return Promise.resolve(Response.json({ success: true }));
				}
				return Promise.reject(new Error("network failed"));
			})
		);

		const response = await fetchValidator({
			url: directoryURL,
			"cf-turnstile-response": "token",
		});

		expect(response.status).toEqual(502);
		expect(await response.json()).toEqual({
			error: "Directory fetch failed",
		});
	});

	it("does not follow target redirects", async () => {
		const fetch = mockedFetch(
			new Response(null, {
				headers: { Location: "https://example.com:8443/anything" },
				status: 302,
			})
		);
		vi.stubGlobal("fetch", fetch);

		const response = await fetchValidator({
			url: directoryURL,
			"cf-turnstile-response": "token",
		});

		expect(response.status).toEqual(502);
		expect(fetch).toHaveBeenLastCalledWith(directoryURL, {
			redirect: "manual",
			signal: expect.any(AbortSignal),
		});
		expect(await response.json()).toEqual({
			error: "Directory returned HTTP 302",
		});
	});

	it("rejects oversized directory responses", async () => {
		vi.stubGlobal("fetch", mockedFetch(new Response("x".repeat(64_001))));

		const response = await fetchValidator({
			url: directoryURL,
			"cf-turnstile-response": "token",
		});

		expect(response.status).toEqual(502);
		expect(await response.json()).toEqual({
			error: "Directory response is too large",
		});
	});

	it.each([new Uint8Array([0xff]), new Uint8Array([0xe2, 0x82])])(
		"reports invalid UTF-8 separately from oversized responses: %s",
		async (body) => {
			vi.stubGlobal("fetch", mockedFetch(new Response(body)));

			const response = await fetchValidator({
				url: directoryURL,
				"cf-turnstile-response": "token",
			});

			expect(response.status).toEqual(502);
			expect(await response.json()).toEqual({
				error: "Directory response could not be read as UTF-8",
			});
		}
	);

	it("proxies a directory response", async () => {
		const directory = {
			keys: [{}],
			purpose: "",
		};
		vi.stubGlobal(
			"fetch",
			mockedFetch(
				new Response(JSON.stringify(directory), {
					headers: { "Content-Type": "text/plain" },
				})
			)
		);

		const response = await fetchValidator({
			url: directoryURL,
			"cf-turnstile-response": "token",
		});

		expect(response.status).toEqual(200);
		expect(response.headers.get("Access-Control-Allow-Origin")).toEqual(
			sampleURL
		);
		expect(response.headers.get("Content-Type")).toEqual(
			"text/plain; charset=utf-8"
		);
		expect(response.headers.get("X-Content-Type-Options")).toEqual("nosniff");
		expect(response.headers.get("X-Directory-Features")).toContain(
			'"content_digest":{"supported":false'
		);
		expect(await response.json()).toEqual(directory);
	});

	it.each([
		["text/html; charset=utf-8", "text/plain; charset=utf-8"],
		["image/svg+xml", "text/plain; charset=utf-8"],
		["application/json; charset=utf-8", "application/json"],
		[
			"application/http-message-signatures-directory+json; charset=utf-8",
			"application/http-message-signatures-directory+json",
		],
	])(
		"sanitizes upstream Content-Type %s to %s with nosniff",
		async (upstreamType, expectedType) => {
			vi.stubGlobal(
				"fetch",
				mockedFetch(
					new Response(JSON.stringify({ keys: [] }), {
						headers: { "Content-Type": upstreamType },
					})
				)
			);

			const response = await fetchValidator({
				url: directoryURL,
				"cf-turnstile-response": "token",
			});

			expect(response.status).toEqual(200);
			expect(response.headers.get("Content-Type")).toEqual(expectedType);
			expect(response.headers.get("X-Content-Type-Options")).toEqual("nosniff");
		}
	);
});
