import {
	AEAD_AES_128_GCM as NobleAEAD_AES_128_GCM,
	AEAD_AES_256_GCM as NobleAEAD_AES_256_GCM,
	AEAD_ChaCha20Poly1305 as NobleAEAD_ChaCha20Poly1305,
	KDF_HKDF_SHA256 as NobleKDF_HKDF_SHA256,
	KEM_DHKEM_X25519_HKDF_SHA256 as NobleKEM_X25519,
} from "@panva/hpke-noble";
import {
	AEAD_AES_128_GCM,
	AEAD_AES_256_GCM,
	AEAD_ChaCha20Poly1305,
	CipherSuite,
	KDF_HKDF_SHA256,
	KEM_DHKEM_P256_HKDF_SHA256,
	KEM_DHKEM_X25519_HKDF_SHA256,
} from "hpke";
import { describe, expect, it, vi } from "vitest";
import { bhttpEncoder } from "../src/bhttp.js";
import { ChunkedOHTTPClient, OHTTPClient } from "../src/client.js";
import { MediaType } from "../src/constants.js";
import {
	AEAD_TAG_SIZE,
	decapsulateRequest,
	encapsulateResponse,
	getResponseNonceLength,
	REQUEST_HEADER_SIZE,
} from "../src/encapsulation.js";
import { OHTTPError, OHTTPErrorCode } from "../src/errors.js";
import { padme } from "../src/index.js";
import {
	AeadId,
	deriveKeyConfig,
	generateKeyConfig,
	getEncLength,
	importKeyConfig,
	KdfId,
	KemId,
	parseKeyConfig,
	serializeKeyConfig,
} from "../src/keyConfig.js";
import { ChunkedOHTTPServer, OHTTPServer } from "../src/server.js";
import { fromHex, hex, supportsChaCha20Poly1305, toHex, ViewSlicingBytes } from "./test-utils.js";
import ohttpJsVectors from "./vectors/ohttp-js.json";
import rfc9458Vectors from "./vectors/rfc9458.json";

describe("OHTTP round-trip", () => {
	it.each([
		["normal", OHTTPClient, OHTTPServer],
		["chunked", ChunkedOHTTPClient, ChunkedOHTTPServer],
	] as const)(
		"should retain only owned request header bytes for %s responses",
		async (_, Client, Server) => {
			const suite = new CipherSuite(
				KEM_DHKEM_X25519_HKDF_SHA256,
				KDF_HKDF_SHA256,
				AEAD_AES_128_GCM,
			);
			const keyConfig = await generateKeyConfig(suite, 1);
			const client = new Client(suite, keyConfig);
			const server = new Server([keyConfig]);
			const { encapsulatedRequest, context } = await client.encapsulate(new Uint8Array([1]));
			const input = new ViewSlicingBytes(encapsulatedRequest);

			const decoded = await server.decapsulate(input);
			input.fill(0);
			const response = new Uint8Array([2]);
			const encrypted = await decoded.context.encryptResponse(response);

			expect(await context.decryptResponse(encrypted)).toEqual(response);
		},
	);

	it.each([
		["normal", OHTTPClient, OHTTPServer],
		["chunked", ChunkedOHTTPClient, ChunkedOHTTPServer],
	] as const)("should own the key-pair container for %s servers", async (_, Client, Server) => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const config = await generateKeyConfig(suite, 1);
		const client = new Client(suite, config);
		const server = new Server([config]);
		const message = new Uint8Array([1]);
		const { encapsulatedRequest } = await client.encapsulate(message);
		Object.assign(config.keyPair, await suite.GenerateKeyPair());

		expect((await server.decapsulate(encapsulatedRequest)).request).toEqual(message);
	});

	it("defaults buffered messages to 1 MiB and validates overrides", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const published = parseKeyConfig(serializeKeyConfig(keyConfig));

		expect(new OHTTPClient(suite, published).maxMessageSize).toBe(1024 * 1024);
		expect(new OHTTPServer([keyConfig]).maxMessageSize).toBe(1024 * 1024);
		for (const maxMessageSize of [-1, 1.5, Number.NaN]) {
			expect(() => new OHTTPClient(suite, published, { maxMessageSize })).toThrow(RangeError);
			expect(() => new OHTTPServer([keyConfig], { maxMessageSize })).toThrow(RangeError);
		}
	});

	it("enforces maxMessageSize in both directions", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		let extracts = 0;
		const responseKdf = KDF_HKDF_SHA256();
		const client = new OHTTPClient(suite, parseKeyConfig(serializeKeyConfig(keyConfig)), {
			padding: 0,
			maxMessageSize: 3,
			responseCrypto: {
				kdf: () =>
					new Proxy(responseKdf, {
						get(target, property) {
							if (property !== "Extract") return Reflect.get(target, property);
							return (...args: Parameters<typeof target.Extract>) => {
								extracts++;
								return target.Extract(...args);
							};
						},
					}),
			},
		});
		const server = new OHTTPServer([keyConfig], { padding: 0, maxMessageSize: 3 });

		await expect(client.encapsulate(new Uint8Array(4))).rejects.toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.MessageTooLarge }),
		);
		const oversizedRequest = await new OHTTPClient(
			suite,
			parseKeyConfig(serializeKeyConfig(keyConfig)),
			{ padding: 0, maxMessageSize: 4 },
		).encapsulate(new Uint8Array(4));
		const setupRecipient = vi.spyOn(suite, "SetupRecipient");
		await expect(server.decapsulate(oversizedRequest.encapsulatedRequest)).rejects.toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.MessageTooLarge }),
		);
		expect(setupRecipient).not.toHaveBeenCalled();
		const { encapsulatedRequest, context } = await client.encapsulate(new Uint8Array(3));
		const { context: serverContext } = await server.decapsulate(encapsulatedRequest);
		await expect(serverContext.encryptResponse(new Uint8Array(4))).rejects.toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.MessageTooLarge }),
		);
		const oversizedResponse = await new OHTTPServer([keyConfig], { padding: 0, maxMessageSize: 4 })
			.decapsulate(encapsulatedRequest)
			.then(({ context }) => context.encryptResponse(new Uint8Array(4)));
		await expect(context.decryptResponse(oversizedResponse)).rejects.toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.MessageTooLarge }),
		);
		expect(extracts).toBe(0);
	});

	// A gateway must not emit a response its client rejects for oversized headers.
	it("rejects response headers over the metadata limit", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const { init } = await new OHTTPClient(suite, keyConfig).encapsulateRequest(
			new Request("https://example.com"),
		);
		const { context } = await new OHTTPServer([keyConfig]).decapsulateRequest(
			new Request("https://gateway.example", init),
		);
		await expect(
			context.encapsulateResponse(new Response(null, { headers: { "x-big": "a".repeat(70_000) } })),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.MessageTooLarge }));
	});

	// Another gateway may still send one: report the limit, not a framing error.
	it("reports response headers over the metadata limit as MessageTooLarge", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const { init, context } = await new OHTTPClient(suite, keyConfig).encapsulateRequest(
			new Request("https://example.com"),
		);
		const { context: serverContext } = await new OHTTPServer([keyConfig]).decapsulate(
			new Uint8Array(await new Request("https://gateway.example", init).arrayBuffer()),
		);
		const oversized = await bhttpEncoder().encodeResponse(
			new Response(null, { headers: { "x-big": "a".repeat(70_000) } }),
			{ maxMetadataSize: Number.MAX_SAFE_INTEGER },
		);
		const response = new Response(await serverContext.encryptResponse(oversized), {
			headers: { "Content-Type": MediaType.RESPONSE },
		});
		await expect(context.decapsulateResponse(response)).rejects.toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.MessageTooLarge }),
		);
	});

	it("limits buffered HTTP bodies and cancels oversized inputs", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new OHTTPClient(suite, parseKeyConfig(serializeKeyConfig(keyConfig)), {
			maxMessageSize: 128,
			padding: 0,
		});
		const server = new OHTTPServer([keyConfig], { maxMessageSize: 128, padding: 0 });

		await expect(
			client.encapsulateRequest(
				new Request("https://example.com", { method: "POST", body: new Uint8Array(256) }),
			),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.MessageTooLarge }));

		const roomyClient = new OHTTPClient(suite, parseKeyConfig(serializeKeyConfig(keyConfig)), {
			maxMessageSize: 1024,
			padding: 0,
		});
		const { init } = await roomyClient.encapsulateRequest(new Request("https://example.com"));
		const { context: serverContext } = await server.decapsulateRequest(
			new Request("https://gateway.example", init),
		);
		await expect(
			serverContext.encapsulateResponse(new Response(new Uint8Array(256))),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.MessageTooLarge }));

		const oversizedBody = (size: number) => {
			let cancelled = false;
			return {
				body: new ReadableStream<Uint8Array>({
					start(controller) {
						controller.enqueue(new Uint8Array(size));
					},
					cancel() {
						cancelled = true;
					},
				}),
				get cancelled() {
					return cancelled;
				},
			};
		};

		const requestSource = oversizedBody(
			128 + REQUEST_HEADER_SIZE + getEncLength(keyConfig.kemId) + AEAD_TAG_SIZE + 1,
		);
		await expect(
			server.decapsulateRequest({
				method: "POST",
				headers: new Headers({ "Content-Type": MediaType.REQUEST }),
				body: requestSource.body,
			} as Request),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.MessageTooLarge }));
		expect(requestSource.cancelled).toBe(true);

		const { context: clientContext } = await client.encapsulateRequest(
			new Request("https://example.com"),
		);
		const responseSource = oversizedBody(128 + getResponseNonceLength(suite) + AEAD_TAG_SIZE + 1);
		await expect(
			clientContext.decapsulateResponse(
				new Response(responseSource.body, { headers: { "Content-Type": MediaType.RESPONSE } }),
			),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.MessageTooLarge }));
		expect(responseSource.cancelled).toBe(true);
	});

	it("encrypts and decrypts a request/response", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		// Server generates key config
		const serverKeyConfig = await generateKeyConfig(suite, 1);

		// Client creates OHTTP client with server's public config
		const clientKeyConfig = {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		};

		const client = new OHTTPClient(suite, clientKeyConfig);

		// Server creates OHTTP server with private key
		const server = new OHTTPServer([serverKeyConfig]);

		// Client encapsulates a request
		const request = new TextEncoder().encode("GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n");
		const { encapsulatedRequest, context } = await client.encapsulate(request);

		// Server decapsulates the request
		const { request: decryptedRequest, context: serverContext } =
			await server.decapsulate(encapsulatedRequest);

		expect(decryptedRequest).toEqual(request);

		// Server creates and encrypts a response
		const response = new TextEncoder().encode("HTTP/1.1 200 OK\r\n\r\nHello");
		const encapsulatedResponse = await serverContext.encryptResponse(response);

		// Client decrypts the response
		const decryptedResponse = await context.decryptResponse(encapsulatedResponse);

		expect(decryptedResponse).toEqual(response);
	});

	it.skipIf(!supportsChaCha20Poly1305)(
		"encrypts and decrypts a ChaCha20-Poly1305 response (default factory)",
		async () => {
			// Response crypto is resolved from the suite's AEAD id, so ChaCha20 works
			// without any override on runtimes with ChaCha20-Poly1305 (e.g. Node 24+).
			const suite = new CipherSuite(
				KEM_DHKEM_X25519_HKDF_SHA256,
				KDF_HKDF_SHA256,
				AEAD_ChaCha20Poly1305,
			);

			const serverKeyConfig = await generateKeyConfig(suite, 1);

			const client = new OHTTPClient(suite, {
				keyId: serverKeyConfig.keyId,
				kemId: serverKeyConfig.kemId,
				publicKey: serverKeyConfig.publicKey,
				symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
			});
			const server = new OHTTPServer([serverKeyConfig]);

			const request = new TextEncoder().encode("GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n");
			const { encapsulatedRequest, context } = await client.encapsulate(request);
			const { context: serverContext } = await server.decapsulate(encapsulatedRequest);

			const response = new TextEncoder().encode("HTTP/1.1 200 OK\r\n\r\nHello over ChaCha20");
			const encapsulatedResponse = await serverContext.encryptResponse(response);

			await expect(context.decryptResponse(encapsulatedResponse)).resolves.toEqual(response);
		},
	);

	it.skipIf(!supportsChaCha20Poly1305)(
		"uses a responseCrypto override for response encryption",
		async () => {
			// Supplying a non-WebCrypto AEAD factory is how browsers / Workers obtain
			// ChaCha20-Poly1305 responses. Here we verify the override is honored by
			// routing response crypto through @panva/hpke-noble.
			const suite = new CipherSuite(
				KEM_DHKEM_X25519_HKDF_SHA256,
				KDF_HKDF_SHA256,
				AEAD_ChaCha20Poly1305,
			);

			const serverKeyConfig = await generateKeyConfig(suite, 1);

			const responseCrypto = { kdf: NobleKDF_HKDF_SHA256, aead: NobleAEAD_ChaCha20Poly1305 };
			const client = new OHTTPClient(
				suite,
				{
					keyId: serverKeyConfig.keyId,
					kemId: serverKeyConfig.kemId,
					publicKey: serverKeyConfig.publicKey,
					symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
				},
				{ responseCrypto },
			);
			const server = new OHTTPServer([serverKeyConfig], { responseCrypto });

			const request = new TextEncoder().encode("GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n");
			const { encapsulatedRequest, context } = await client.encapsulate(request);
			const { context: serverContext } = await server.decapsulate(encapsulatedRequest);

			const response = new TextEncoder().encode("HTTP/1.1 200 OK\r\n\r\nHello from noble");
			const encapsulatedResponse = await serverContext.encryptResponse(response);

			await expect(context.decryptResponse(encapsulatedResponse)).resolves.toEqual(response);
		},
	);

	it("interops: WebCrypto-default server with a noble-override client", async () => {
		// The override must produce byte-identical output to the default factory,
		// otherwise a default server and an overridden client could not interop.
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const client = new OHTTPClient(
			suite,
			{
				keyId: serverKeyConfig.keyId,
				kemId: serverKeyConfig.kemId,
				publicKey: serverKeyConfig.publicKey,
				symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
			},
			{ responseCrypto: { kdf: NobleKDF_HKDF_SHA256, aead: NobleAEAD_AES_128_GCM } },
		);
		// Server uses the default (WebCrypto) factories.
		const server = new OHTTPServer([serverKeyConfig]);

		const request = new TextEncoder().encode("GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n");
		const { encapsulatedRequest, context } = await client.encapsulate(request);
		const { context: serverContext } = await server.decapsulate(encapsulatedRequest);

		const response = new TextEncoder().encode("HTTP/1.1 200 OK\r\n\r\nHello");
		const encapsulatedResponse = await serverContext.encryptResponse(response);

		await expect(context.decryptResponse(encapsulatedResponse)).resolves.toEqual(response);
	});

	it("rejects a responseCrypto override whose algorithm differs from the suite", async () => {
		// An override may swap the implementation, not the algorithm. Here the
		// suite negotiated AES-128-GCM but the override AEAD is AES-256-GCM, and
		// both sides know that before a single request goes out.
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const serverKeyConfig = await generateKeyConfig(suite, 1);
		const responseCrypto = { aead: AEAD_AES_256_GCM };

		expect(() => new OHTTPServer([serverKeyConfig], { responseCrypto })).toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.UnsupportedCipherSuite }),
		);
		expect(
			() =>
				new OHTTPClient(
					suite,
					{
						keyId: serverKeyConfig.keyId,
						kemId: serverKeyConfig.kemId,
						publicKey: serverKeyConfig.publicKey,
						symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
					},
					{ responseCrypto },
				),
		).toThrow(expect.objectContaining({ code: OHTTPErrorCode.UnsupportedCipherSuite }));
	});

	it("supports a custom responseCrypto KDF that allows one operation at a time per instance", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const serialKdf = () => {
			const inner = KDF_HKDF_SHA256();
			let busy = false;
			const single = async <T>(fn: () => Promise<T>): Promise<T> => {
				if (busy) throw new Error("concurrent KDF call on one instance");
				busy = true;
				try {
					return await fn();
				} finally {
					busy = false;
				}
			};
			return {
				...inner,
				Extract: (salt: Uint8Array, ikm: Uint8Array) => single(() => inner.Extract(salt, ikm)),
				Expand: (prk: Uint8Array, info: Uint8Array, L: number) =>
					single(() => inner.Expand(prk, info, L)),
			};
		};
		const responseCrypto = { kdf: serialKdf };

		for (const [client, server] of [
			[
				new OHTTPClient(suite, keyConfig, { responseCrypto }),
				new OHTTPServer([keyConfig], { responseCrypto }),
			],
			[
				new ChunkedOHTTPClient(suite, keyConfig, { responseCrypto }),
				new ChunkedOHTTPServer([keyConfig], { responseCrypto }),
			],
		] as const) {
			await Promise.all(
				[1, 2].map(async (id) => {
					const payload = new Uint8Array([id, id + 10]);
					const { encapsulatedRequest, context: clientCtx } = await client.encapsulate(payload);
					const { context: serverCtx } = await server.decapsulate(encapsulatedRequest);
					const encapsulatedResponse = await serverCtx.encryptResponse(payload);
					expect(await clientCtx.decryptResponse(encapsulatedResponse)).toEqual(payload);
				}),
			);
		}
	});

	it("rejects a key identifier that does not fit one byte", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = { ...(await generateKeyConfig(suite, 1)), keyId: 257 };
		for (const Client of [OHTTPClient, ChunkedOHTTPClient]) {
			expect(() => new Client(suite, keyConfig)).toThrow(
				expect.objectContaining({ code: OHTTPErrorCode.InvalidKeyConfig }),
			);
		}
	});

	it("supports multiple key configs for key rotation", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		// Generate two key configs
		const oldKeyConfig = await generateKeyConfig(suite, 1);
		const newKeyConfig = await generateKeyConfig(suite, 2);

		// Server supports both keys
		const server = new OHTTPServer([oldKeyConfig, newKeyConfig]);

		// Client using old key
		const oldClient = new OHTTPClient(suite, {
			keyId: oldKeyConfig.keyId,
			kemId: oldKeyConfig.kemId,
			publicKey: oldKeyConfig.publicKey,
			symmetricAlgorithms: oldKeyConfig.symmetricAlgorithms,
		});

		// Client using new key
		const newClient = new OHTTPClient(suite, {
			keyId: newKeyConfig.keyId,
			kemId: newKeyConfig.kemId,
			publicKey: newKeyConfig.publicKey,
			symmetricAlgorithms: newKeyConfig.symmetricAlgorithms,
		});

		const request = new Uint8Array([1, 2, 3, 4]);

		// Both should work
		const { encapsulatedRequest: old } = await oldClient.encapsulate(request);
		const { encapsulatedRequest: newReq } = await newClient.encapsulate(request);

		const { request: r1 } = await server.decapsulate(old);
		const { request: r2 } = await server.decapsulate(newReq);

		expect(r1).toEqual(request);
		expect(r2).toEqual(request);
	});

	it("rejects unknown key ID", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		// Client uses a different key ID
		const fakeKeyConfig = await generateKeyConfig(suite, 99);

		const client = new OHTTPClient(suite, {
			keyId: fakeKeyConfig.keyId,
			kemId: fakeKeyConfig.kemId,
			publicKey: fakeKeyConfig.publicKey,
			symmetricAlgorithms: fakeKeyConfig.symmetricAlgorithms,
		});

		const server = new OHTTPServer([serverKeyConfig]);

		const { encapsulatedRequest } = await client.encapsulate(new Uint8Array([1, 2, 3]));

		await expect(server.decapsulate(encapsulatedRequest)).rejects.toThrow(OHTTPError);
	});
});

describe("RFC 9458 Appendix A test vectors", () => {
	const vector = rfc9458Vectors.vectors[0];
	if (vector === undefined) {
		throw new Error("No test vector found");
	}

	/**
	 * Server side of the RFC's exchange, rebuilt from the gateway private key.
	 *
	 * The RFC's config advertises AES-128-GCM and ChaCha20-Poly1305 under one key
	 * identifier, so the gateway takes a suite for each.
	 */
	async function rfcServer() {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const chacha = new CipherSuite(
			KEM_DHKEM_X25519_HKDF_SHA256,
			KDF_HKDF_SHA256,
			AEAD_ChaCha20Poly1305,
		);
		const keyConfig = await importKeyConfig(
			[suite, chacha],
			vector.keyId,
			hex(vector.publicKey),
			hex(vector.privateKey),
		);
		return { suite, keyConfig };
	}

	it("publishes the RFC's key config byte for byte", async () => {
		const { keyConfig } = await rfcServer();

		// Both pairs, in the RFC's order, from the suites the gateway serves.
		expect(toHex(serializeKeyConfig(keyConfig))).toBe(vector.keyConfig);
	});

	it("parses the RFC key config correctly", () => {
		const config = parseKeyConfig(hex(vector.keyConfig));

		expect(config.keyId).toBe(vector.keyId);
		expect(config.kemId).toBe(vector.kemId);
		expect(config.symmetricAlgorithms).toEqual(vector.symmetricAlgorithms);
		// Canonical: what we parsed re-encodes to exactly the RFC's bytes.
		expect(toHex(serializeKeyConfig(config))).toBe(vector.keyConfig);
	});

	// The gateway direction is fully deterministic from the private key - no
	// randomness to control - so it pins the request key schedule against bytes
	// this library did not generate.
	it("decapsulates the RFC's encapsulated request", async () => {
		const { keyConfig } = await rfcServer();
		const server = new OHTTPServer([keyConfig]);

		const { request } = await server.decapsulate(hex(vector.encapsulatedRequest));

		expect(toHex(request)).toBe(vector.request);
	});

	// Response encryption takes the nonce as an argument, so feeding the RFC's
	// nonce back in makes this leg deterministic too. This is the test that
	// catches a broken response key schedule: a round-trip cannot, because it
	// would derive the same wrong key on both sides.
	it("reproduces the RFC's encapsulated response byte for byte", async () => {
		const { keyConfig } = await rfcServer();
		const ctx = await decapsulateRequest(hex(vector.encapsulatedRequest), [keyConfig]);

		const encapsulatedResponse = await encapsulateResponse(
			ctx,
			hex(vector.response),
			hex(vector.responseNonce),
		);

		expect(toHex(encapsulatedResponse)).toBe(vector.encapsulatedResponse);
	});

	// The plaintext omits the empty header section, which the high-level API must accept.
	it("decodes the RFC's request plaintext", async () => {
		const { keyConfig } = await rfcServer();
		const { request } = await new OHTTPServer([keyConfig]).decapsulateRequest(
			new Request("https://gateway.example/", {
				method: "POST",
				headers: { "Content-Type": MediaType.REQUEST },
				body: hex(vector.encapsulatedRequest),
			}),
		);
		expect(request.method).toBe("GET");
		expect(request.url).toBe("https://example.com/");
	});

	it("uses max(Nn, Nk) for the response nonce, as the RFC's vector does", async () => {
		const { suite } = await rfcServer();
		expect(getResponseNonceLength(suite)).toBe(hex(vector.responseNonce).length);
	});
});

describe("Interoperability with chris-wood/ohttp-js", () => {
	const vector = ohttpJsVectors.vectors[0];
	if (!vector) throw new Error("No ohttp-js test vector found");

	it("decrypts a request encapsulated by ohttp-js", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const seed = fromHex(vector.seed);
		if (!seed) throw new Error("Invalid seed");

		const keyConfig = await deriveKeyConfig(suite, seed, vector.keyId);

		const server = new OHTTPServer([keyConfig]);

		const encodedClientRequest = fromHex(vector.encapsulatedRequest);
		if (!encodedClientRequest) throw new Error("Invalid request");

		const { request } = await server.decapsulate(encodedClientRequest);
		expect(request.length).toBeGreaterThan(0);
	});
});

describe("OHTTP error handling", () => {
	it("produces opaque decryption errors", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const server = new OHTTPServer([serverKeyConfig]);

		// Corrupted encapsulated request
		const corrupted = new Uint8Array(100);
		corrupted[0] = 1; // keyId
		corrupted[1] = 0;
		corrupted[2] = 0x20; // kemId
		corrupted[3] = 0;
		corrupted[4] = 1; // kdfId
		corrupted[5] = 0;
		corrupted[6] = 1; // aeadId
		// Fill rest with garbage

		try {
			await server.decapsulate(corrupted);
			expect.fail("Should have thrown");
		} catch (e) {
			expect(e).toBeInstanceOf(OHTTPError);
			const error = e as OHTTPError;
			// Error message should be opaque
			expect(error.message).not.toContain("key");
			expect(error.message).not.toContain("nonce");
			expect(error.code).toBe(OHTTPErrorCode.DecryptionFailed);
		}
	});

	it("rejects unsupported cipher suite", async () => {
		const aesGcmSuite = new CipherSuite(
			KEM_DHKEM_X25519_HKDF_SHA256,
			KDF_HKDF_SHA256,
			AEAD_AES_128_GCM,
		);

		// Server only supports AES-GCM
		const serverKeyConfig = await generateKeyConfig(aesGcmSuite, 1);

		// Client tries to use ChaCha20-Poly1305
		expect(() => {
			const chachaSuite = new CipherSuite(
				KEM_DHKEM_X25519_HKDF_SHA256,
				KDF_HKDF_SHA256,
				AEAD_ChaCha20Poly1305,
			);
			new OHTTPClient(chachaSuite, {
				keyId: serverKeyConfig.keyId,
				kemId: serverKeyConfig.kemId,
				publicKey: serverKeyConfig.publicKey,
				symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms, // Only AES-GCM
			});
		}).toThrow(OHTTPError);
	});

	it("rejects request with truncated header", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const server = new OHTTPServer([serverKeyConfig]);

		// Truncated request - only keyId + kemId (3 bytes), missing rest of header
		const truncated = new Uint8Array([1, 0, 0x20]);

		await expect(server.decapsulate(truncated)).rejects.toThrow(OHTTPError);
	});

	it("rejects response with wrong nonce length", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const client = new OHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});

		const request = new Uint8Array([1, 2, 3]);
		const { context } = await client.encapsulate(request);

		// Response nonce should be 16 bytes for AES-128-GCM (max(Nn=12, Nk=16))
		// Send a truncated response with only 8 bytes of nonce
		const badResponse = new Uint8Array(8 + 16 + 16); // 8-byte nonce + fake ciphertext

		await expect(context.decryptResponse(badResponse)).rejects.toThrow();
	});
});

describe("OHTTP Request/Response API", () => {
	it("round-trips HTTP Request/Response", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const client = new OHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});

		const server = new OHTTPServer([serverKeyConfig]);

		// Client creates and encapsulates HTTP Request
		const httpRequest = new Request("https://target.example.com/api/data", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ query: "test" }),
		});

		const { init, context: clientContext } = await client.encapsulateRequest(httpRequest);

		// Verify init format
		expect(init.method).toBe("POST");
		expect((init.headers as Record<string, string>)["Content-Type"]).toBe(MediaType.REQUEST);
		expect(init.redirect).toBe("manual");

		// Server decapsulates
		const relayRequest = new Request("https://relay.example.com/ohttp", init);
		const { request: innerRequest, context: serverContext } =
			await server.decapsulateRequest(relayRequest);

		// Verify inner request
		expect(innerRequest.url).toBe("https://target.example.com/api/data");
		expect(innerRequest.method).toBe("POST");
		expect(innerRequest.headers.get("content-type")).toBe("application/json");
		const body = await innerRequest.json();
		expect(body).toEqual({ query: "test" });

		// Server creates and encapsulates response
		const httpResponse = new Response(JSON.stringify({ result: "success" }), {
			status: 200,
			headers: { "Content-Type": "application/json" },
		});

		const encapsulatedResponse = await serverContext.encapsulateResponse(httpResponse);

		// Verify encapsulated response format
		expect(encapsulatedResponse.status).toBe(200);
		expect(encapsulatedResponse.headers.get("content-type")).toBe(MediaType.RESPONSE);

		// Client decapsulates response
		const innerResponse = await clientContext.decapsulateResponse(encapsulatedResponse);

		// Verify inner response
		expect(innerResponse.status).toBe(200);
		expect(innerResponse.headers.get("content-type")).toBe("application/json");
		const responseBody = await innerResponse.json();
		expect(responseBody).toEqual({ result: "success" });
	});

	it.each([
		[MediaType.REQUEST, OHTTPClient, OHTTPServer],
		[MediaType.CHUNKED_REQUEST, ChunkedOHTTPClient, ChunkedOHTTPServer],
	] as const)("rejects PUT for %s", async (type, Client, Server) => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const key = await generateKeyConfig(suite, 1);
		const bytes = await bhttpEncoder().encodeRequest(new Request("https://target.example/"));
		const { encapsulatedRequest } = await new Client(suite, key).encapsulate(bytes);
		const request = new Request("https://relay.example/", {
			method: "PUT",
			headers: { "Content-Type": type },
			body: encapsulatedRequest,
		});

		await expect(new Server([key]).decapsulateRequest(request)).rejects.toMatchObject({
			code: OHTTPErrorCode.InvalidMessage,
		});
	});

	const conflictingHost = new Request("https://target.example/", {
		headers: { host: "other.example" },
	});
	it.skipIf(!conflictingHost.headers.has("host")).each([OHTTPClient, ChunkedOHTTPClient])(
		"%s rejects a Host that conflicts with the inner URL",
		async (Client) => {
			const suite = new CipherSuite(
				KEM_DHKEM_X25519_HKDF_SHA256,
				KDF_HKDF_SHA256,
				AEAD_AES_128_GCM,
			);
			const key = await generateKeyConfig(suite, 1);
			await expect(
				new Client(suite, key).encapsulateRequest(conflictingHost),
			).rejects.toMatchObject({
				code: OHTTPErrorCode.InvalidMessage,
			});
		},
	);

	const expectRequest = new Request("https://target.example/", {
		method: "POST",
		headers: { Expect: "100-Continue" },
	});
	it.skipIf(!expectRequest.headers.has("expect"))(
		"rejects 100-continue on both buffered endpoints",
		async () => {
			const suite = new CipherSuite(
				KEM_DHKEM_X25519_HKDF_SHA256,
				KDF_HKDF_SHA256,
				AEAD_AES_128_GCM,
			);
			const key = await generateKeyConfig(suite, 1);
			const client = new OHTTPClient(suite, key);
			await expect(client.encapsulateRequest(expectRequest)).rejects.toMatchObject({
				code: OHTTPErrorCode.InvalidMessage,
			});

			const bytes = await bhttpEncoder().encodeRequest(expectRequest);
			const { encapsulatedRequest } = await client.encapsulate(bytes);
			const request = new Request("https://relay.example/", {
				method: "POST",
				headers: { "Content-Type": MediaType.REQUEST },
				body: encapsulatedRequest,
			});
			await expect(new OHTTPServer([key]).decapsulateRequest(request)).rejects.toMatchObject({
				code: OHTTPErrorCode.InvalidMessage,
			});
		},
	);

	it("rejects request with wrong content-type", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const server = new OHTTPServer([serverKeyConfig]);

		// Request with wrong content-type
		const badRequest = new Request("https://relay.example.com/ohttp", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: "{}",
		});

		await expect(server.decapsulateRequest(badRequest)).rejects.toThrow(OHTTPError);
	});

	it("rejects response with wrong content-type or status", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const client = new OHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});

		const httpRequest = new Request("https://target.example.com/", { method: "GET" });
		const { context } = await client.encapsulateRequest(httpRequest);

		// Wrong content-type or non-200 status must reject and release the body
		for (const init of [
			{ status: 200, headers: { "Content-Type": "text/plain" } },
			{ status: 400, headers: { "Content-Type": MediaType.RESPONSE } },
		]) {
			const cancel = vi.fn();
			const badResponse = new Response(new ReadableStream({ cancel }), init);
			await expect(context.decapsulateResponse(badResponse)).rejects.toThrow(OHTTPError);
			expect(cancel).toHaveBeenCalled();
		}
	});

	it("reports malformed inner bhttp as InvalidMessage", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const server = new OHTTPServer([serverKeyConfig]);
		const client = new OHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});

		// Create valid OHTTP encapsulation but with invalid binary HTTP inside
		const invalidBinaryHttp = new Uint8Array([0xff, 0xff, 0xff]); // Invalid binary HTTP
		const { encapsulatedRequest } = await client.encapsulate(invalidBinaryHttp);

		// Server decrypts successfully but bhttp decode fails, which is a framing
		// error rather than a crypto one
		try {
			// Build a proper OHTTP request
			const ohttpRequest = new Request("https://relay.example.com/", {
				method: "POST",
				headers: { "Content-Type": MediaType.REQUEST },
				body: new Uint8Array(encapsulatedRequest).buffer as ArrayBuffer,
			});
			await server.decapsulateRequest(ohttpRequest);
			expect.fail("Should have thrown");
		} catch (e) {
			expect(e).toBeInstanceOf(OHTTPError);
			expect((e as OHTTPError).code).toBe(OHTTPErrorCode.InvalidMessage);
		}
	});
});

describe("multi-suite key configs (RFC 9458 Appendix A)", () => {
	const kdf = KDF_HKDF_SHA256;
	const aes128 = () => new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, kdf, AEAD_AES_128_GCM);
	const aes256 = () => new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, kdf, AEAD_AES_256_GCM);

	it("serves two AEADs under one key identifier", async () => {
		const keyConfig = await generateKeyConfig([aes128(), aes256()], 1);

		expect(keyConfig.symmetricAlgorithms).toEqual([
			{ kdfId: KdfId.HKDF_SHA256, aeadId: AeadId.AES_128_GCM },
			{ kdfId: KdfId.HKDF_SHA256, aeadId: AeadId.AES_256_GCM },
		]);

		const server = new OHTTPServer([keyConfig]);
		// What the gateway publishes: one config, both pairs.
		const published = parseKeyConfig(serializeKeyConfig(keyConfig));
		const request = new TextEncoder().encode("GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n");
		const response = new TextEncoder().encode("HTTP/1.1 200 OK\r\n\r\nHello");

		// Each client picks a different pair from the same published config, and
		// the gateway follows the request header to the matching suite.
		for (const suite of [aes128(), aes256()]) {
			const client = new OHTTPClient(suite, published);
			const { encapsulatedRequest, context } = await client.encapsulate(request);
			const { request: decrypted, context: serverContext } =
				await server.decapsulate(encapsulatedRequest);

			expect(decrypted).toEqual(request);
			await expect(
				context.decryptResponse(await serverContext.encryptResponse(response)),
			).resolves.toEqual(response);
		}
	});

	it("rejects suites that disagree on the KEM or repeat a pair", async () => {
		await expect(generateKeyConfig([aes128(), aes128()], 1)).rejects.toThrow(/INVALID_KEY_CONFIG/);
		await expect(generateKeyConfig([], 1)).rejects.toThrow(/INVALID_KEY_CONFIG/);

		// Different KEM: one key pair cannot serve both.
		const p256 = new CipherSuite(KEM_DHKEM_P256_HKDF_SHA256, kdf, AEAD_AES_128_GCM);
		await expect(generateKeyConfig([aes128(), p256], 1)).rejects.toThrow(/INVALID_KEY_CONFIG/);

		// Same KEM id, different implementation, so the key pair is not portable
		// between them. The id alone does not catch this, and the pair has to
		// differ from the first suite's or the duplicate check fires instead.
		const noble = new CipherSuite(NobleKEM_X25519, NobleKDF_HKDF_SHA256, NobleAEAD_AES_256_GCM);
		await expect(generateKeyConfig([aes128(), noble], 1)).rejects.toThrow(/INVALID_KEY_CONFIG/);
	});

	it("serves a response with the AEAD the request selected", async () => {
		// responseCrypto is fixed at construction while the suite is per request,
		// so a gateway serving two AEADs supplies a factory for each.
		const keyConfig = await generateKeyConfig([aes128(), aes256()], 1);
		const gateway = new OHTTPServer([keyConfig], {
			responseCrypto: { aead: [AEAD_AES_128_GCM, AEAD_AES_256_GCM] },
		});
		const published = parseKeyConfig(serializeKeyConfig(keyConfig));
		const response = new TextEncoder().encode("HTTP/1.1 200 OK\r\n\r\nHello");

		for (const suite of [aes128(), aes256()]) {
			const client = new OHTTPClient(suite, published);
			const { encapsulatedRequest, context } = await client.encapsulate(new Uint8Array([1]));
			const { context: serverContext } = await gateway.decapsulate(encapsulatedRequest);

			await expect(
				context.decryptResponse(await serverContext.encryptResponse(response)),
			).resolves.toEqual(response);
		}
	});

	it("rejects an override with no factory for a served algorithm", async () => {
		// A gateway that adds an AEAD and forgets its factory would otherwise
		// serve one pair and fail the other after the request had decrypted.
		const keyConfig = await generateKeyConfig([aes128(), aes256()], 1);

		expect(
			() => new OHTTPServer([keyConfig], { responseCrypto: { aead: AEAD_AES_256_GCM } }),
		).toThrow(expect.objectContaining({ code: OHTTPErrorCode.UnsupportedCipherSuite }));
		expect(
			() =>
				new OHTTPServer([keyConfig], {
					responseCrypto: { aead: [AEAD_AES_128_GCM, AEAD_AES_256_GCM] },
				}),
		).not.toThrow();
	});

	it("rejects a config whose advertised algorithms outrun its suites", async () => {
		// The constructors keep the two in step; a spread does not, and the server
		// is the last place to catch it before the lie reaches a client.
		const keyConfig = await generateKeyConfig(aes128(), 1);
		const lying = {
			...keyConfig,
			symmetricAlgorithms: [
				{ kdfId: KdfId.HKDF_SHA256, aeadId: AeadId.AES_128_GCM },
				{ kdfId: KdfId.HKDF_SHA256, aeadId: AeadId.AES_256_GCM },
			],
		};

		expect(() => new OHTTPServer([lying])).toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.InvalidKeyConfig }),
		);
		expect(() => new OHTTPServer([{ ...keyConfig, kemId: KemId.ML_KEM_768 }])).toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.InvalidKeyConfig }),
		);
		// A keyId the wire format cannot carry: the header is one byte, so this
		// config would answer UnknownKeyId to every request.
		expect(() => new OHTTPServer([{ ...keyConfig, keyId: 256 }])).toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.InvalidKeyConfig }),
		);
	});
});

describe("client public key import", () => {
	it("retries after a failed import instead of caching the rejection", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);

		// Shadow the instance method: the first import fails, the rest work.
		const real = suite.DeserializePublicKey.bind(suite);
		let failNext = true;
		let imports = 0;
		(suite as { DeserializePublicKey: typeof real }).DeserializePublicKey = (bytes) => {
			imports += 1;
			if (failNext) {
				failNext = false;
				return Promise.reject(new Error("importKey failed"));
			}
			return real(bytes);
		};

		const client = new OHTTPClient(suite, parseKeyConfig(serializeKeyConfig(keyConfig)));
		await expect(client.encapsulate(new Uint8Array([1]))).rejects.toThrow("importKey failed");
		// A cached rejection would poison the client for the rest of its life.
		await expect(client.encapsulate(new Uint8Array([1]))).resolves.toBeDefined();

		// And the successful import is kept: this is the 6% the memo buys.
		await client.encapsulate(new Uint8Array([1]));
		await client.encapsulate(new Uint8Array([1]));
		expect(imports).toBe(2);
	});
});

describe("client bhttp framing errors", () => {
	it("reports malformed inner bhttp from the gateway as InvalidMessage", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const serverKeyConfig = await generateKeyConfig(suite, 1);
		const server = new OHTTPServer([serverKeyConfig]);
		const client = new OHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});

		const { init, context } = await client.encapsulateRequest(
			new Request("https://target.example.com/", { method: "GET" }),
		);
		const { context: serverContext } = await server.decapsulate(
			new Uint8Array(await new Request("https://relay.example.com/", init).arrayBuffer()),
		);

		// Framing indicator 4, which bhttp does not define: the gateway sealed a
		// response the client can decrypt but cannot parse.
		const encrypted = await serverContext.encryptResponse(new Uint8Array([0x04, 0x00]));

		await expect(
			context.decapsulateResponse(
				new Response(encrypted, { headers: { "Content-Type": MediaType.RESPONSE } }),
			),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.InvalidMessage }));
	});
});

describe("server key config list", () => {
	const suite = () =>
		new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

	it("rejects duplicate key identifiers", async () => {
		// Lookup is by keyId, so the second config would never be reached.
		const first = await generateKeyConfig(suite(), 1);
		const second = await generateKeyConfig(suite(), 1);

		expect(() => new OHTTPServer([first, second])).toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.InvalidKeyConfig }),
		);
		expect(() => new ChunkedOHTTPServer([first, second])).toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.InvalidKeyConfig }),
		);
	});

	it("rejects an empty list", () => {
		expect(() => new OHTTPServer([])).toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.InvalidKeyConfig }),
		);
	});
});

describe("HTTP padding", () => {
	it("uses Padmé totals for larger requests and responses", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new OHTTPClient(suite, keyConfig);
		const server = new OHTTPServer([keyConfig]);
		const body = "x".repeat(20000);
		const request = () => new Request("https://example.com/", { method: "POST", body });
		const { init, context } = await client.encapsulateRequest(request());
		const bytes = new Uint8Array(await new Request("https://gateway.example/", init).arrayBuffer());
		const plaintext = await server.decapsulate(bytes);
		expect(plaintext.request.length).toBe(
			padme((await bhttpEncoder().encodeRequest(request())).length),
		);
		const received = await server.decapsulateRequest(
			new Request("https://gateway.example/", { ...init, body: bytes }),
		);
		expect(await received.request.text()).toBe(body);
		const response = await received.context.encapsulateResponse(new Response(body));
		const responseBytes = new Uint8Array(await response.arrayBuffer());
		expect(responseBytes.length - getResponseNonceLength(suite) - AEAD_TAG_SIZE).toBe(
			padme((await bhttpEncoder().encodeResponse(new Response(body))).length),
		);
		expect(
			await (
				await context.decapsulateResponse(
					new Response(responseBytes, { headers: response.headers }),
				)
			).text(),
		).toBe(body);
	});
	it.each([
		[{}, 1024],
		[{ maxMessageSize: 2048 }, 1024],
		[{ maxMessageSize: 2048, padding: 0 }, 0],
		[{ padding: 128 }, 128],
		[{ padding: () => 2048 }, 2048],
	] as const)("should pad both directions with options %j", async (options, paddedLength) => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new OHTTPClient(suite, keyConfig, options);
		const server = new OHTTPServer([keyConfig], options);
		const request = () => new Request("https://example.com/", { method: "POST", body: "hello" });
		const { init, context } = await client.encapsulateRequest(request());
		const wireRequest = new Uint8Array(
			await new Request("https://gateway.example/", init).arrayBuffer(),
		);
		const { request: plaintext } = await server.decapsulate(wireRequest);
		expect(plaintext).toHaveLength(
			paddedLength || (await bhttpEncoder().encodeRequest(request())).length,
		);
		const received = await server.decapsulateRequest(
			new Request("https://gateway.example/", { ...init, body: wireRequest }),
		);
		expect(await received.request.text()).toBe("hello");
		const response = await received.context.encapsulateResponse(new Response("world"));
		const wireResponse = new Uint8Array(await response.arrayBuffer());
		expect(wireResponse.length - getResponseNonceLength(suite) - AEAD_TAG_SIZE).toBe(
			paddedLength || (await bhttpEncoder().encodeResponse(new Response("world"))).length,
		);
		const decoded = await context.decapsulateResponse(
			new Response(wireResponse, { headers: response.headers }),
		);
		expect(await decoded.text()).toBe("world");
	});

	it("rejects minimum padding above the limit at construction", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		for (const options of [
			{ maxMessageSize: 1000 },
			{ maxMessageSize: 1000, padding: 1024 },
			{ maxMessageSize: 1000, padding: () => 1024 },
			{ padding: () => NaN },
		]) {
			expect(() => new OHTTPClient(suite, keyConfig, options)).toThrow(RangeError);
			expect(() => new OHTTPServer([keyConfig], options)).toThrow(RangeError);
		}
		expect(
			() => new OHTTPClient(suite, keyConfig, { maxMessageSize: 1000, padding: 0 }),
		).not.toThrow();
		expect(() => new OHTTPServer([keyConfig], { maxMessageSize: 1000, padding: 0 })).not.toThrow();
	});

	it.each([-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		"should reject padding %s during construction",
		async (padding) => {
			const suite = new CipherSuite(
				KEM_DHKEM_X25519_HKDF_SHA256,
				KDF_HKDF_SHA256,
				AEAD_AES_128_GCM,
			);
			const keyConfig = await generateKeyConfig(suite, 1);
			expect(() => new OHTTPClient(suite, keyConfig, { padding })).toThrow(RangeError);
			expect(() => new OHTTPServer([keyConfig], { padding })).toThrow(RangeError);
		},
	);
});
