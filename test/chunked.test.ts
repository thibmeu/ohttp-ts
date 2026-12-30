import {
	AEAD_ChaCha20Poly1305 as NobleAEAD_ChaCha20Poly1305,
	KDF_HKDF_SHA256 as NobleKDF_HKDF_SHA256,
} from "@panva/hpke-noble";
import { BHttpRequestStreamEncoder, MessageLimitExceededError } from "bhttp-ts";
import {
	AEAD_AES_128_GCM,
	AEAD_AES_256_GCM,
	AEAD_ChaCha20Poly1305,
	CipherSuite,
	KDF_HKDF_SHA256,
	KEM_DHKEM_X25519_HKDF_SHA256,
} from "hpke";
import { encode as encodeVarint } from "quicvarint";
import { describe, expect, it, vi } from "vitest";
import { bhttpEncoder } from "../src/bhttp.js";
import { ChunkedOHTTPClient } from "../src/client.js";
import { CHUNKED_REQUEST_LABEL, CHUNKED_RESPONSE_LABEL, MediaType } from "../src/constants.js";
import {
	AEAD_TAG_SIZE,
	buildRequestInfo,
	computeChunkNonce,
	DEFAULT_MAX_FRAME_SIZE,
	deriveResponseKeys,
	frameChunk,
	getResponseNonceLength,
	parseFramedChunk,
	parseRequestHeader,
	sealResponseChunk,
} from "../src/encapsulation.js";
import { OHTTPError, OHTTPErrorCode } from "../src/errors.js";
import { padme } from "../src/index.js";
import {
	AeadId,
	generateKeyConfig,
	importKeyConfig,
	KdfId,
	KemId,
	parseKeyConfig,
	serializeKeyConfig,
} from "../src/keyConfig.js";
import { ChunkedOHTTPServer } from "../src/server.js";
import { concat } from "../src/utils.js";
import { collectStream, hex, hpkeOf, supportsChaCha20Poly1305, toHex } from "./test-utils.js";
import chunkedVectors from "./vectors/chunked-ohttp-08.json";

describe("chunk framing", () => {
	it("frames non-final chunk with varint length", () => {
		const data = new Uint8Array([1, 2, 3, 4, 5]);
		const framed = frameChunk(data, false);

		// Length 5 encodes as single byte 0x05
		expect(framed[0]).toBe(5);
		expect(framed.slice(1)).toEqual(data);
	});

	it("refuses an empty non-final chunk, whose zero length would mark it final", () => {
		expect(() => frameChunk(new Uint8Array(0), false)).toThrow(/CHUNK_LIMIT_EXCEEDED/);
		expect(frameChunk(new Uint8Array(0), true)).toEqual(new Uint8Array([0]));
	});

	it("frames final chunk with zero length prefix", () => {
		const data = new Uint8Array([1, 2, 3]);
		const framed = frameChunk(data, true);

		// Final chunk has 0 length prefix
		expect(framed[0]).toBe(0);
		expect(framed.slice(1)).toEqual(data);
	});

	it("parses non-final chunk", () => {
		const data = new Uint8Array([1, 2, 3, 4, 5]);
		const framed = frameChunk(data, false);

		const parsed = parseFramedChunk(framed, { endOfStream: true });
		expect(parsed).toBeDefined();
		expect(parsed?.isFinal).toBe(false);
		expect(parsed?.ciphertext).toEqual(data);
		expect(parsed?.bytesConsumed).toBe(framed.length);
	});

	it("parses final chunk", () => {
		const data = new Uint8Array([1, 2, 3]);
		const framed = frameChunk(data, true);

		const parsed = parseFramedChunk(framed, { endOfStream: true });
		expect(parsed).toBeDefined();
		expect(parsed?.isFinal).toBe(true);
		expect(parsed?.ciphertext).toEqual(data);
	});

	it("parses multiple chunks from concatenated data", () => {
		const chunk1 = new Uint8Array([1, 2, 3]);
		const chunk2 = new Uint8Array([4, 5]);
		const chunk3 = new Uint8Array([6, 7, 8, 9]);

		const framed1 = frameChunk(chunk1, false);
		const framed2 = frameChunk(chunk2, false);
		const framed3 = frameChunk(chunk3, true);

		const combined = concat(framed1, framed2, framed3);

		// Parse first chunk
		const parsed1 = parseFramedChunk(combined, { endOfStream: true });
		expect(parsed1?.isFinal).toBe(false);
		expect(parsed1?.ciphertext).toEqual(chunk1);

		// Parse second chunk
		const remaining1 = combined.slice(parsed1?.bytesConsumed ?? 0);
		const parsed2 = parseFramedChunk(remaining1, { endOfStream: true });
		expect(parsed2?.isFinal).toBe(false);
		expect(parsed2?.ciphertext).toEqual(chunk2);

		// Parse final chunk
		const remaining2 = remaining1.slice(parsed2?.bytesConsumed ?? 0);
		const parsed3 = parseFramedChunk(remaining2, { endOfStream: true });
		expect(parsed3?.isFinal).toBe(true);
		expect(parsed3?.ciphertext).toEqual(chunk3);
	});

	it("waits on empty input and rejects it at end of stream", () => {
		expect(parseFramedChunk(new Uint8Array(0))).toBeUndefined();
		expect(() => parseFramedChunk(new Uint8Array(0), { endOfStream: true })).toThrow(
			/INVALID_MESSAGE/,
		);
	});

	it("waits on an incomplete non-final chunk and rejects it at end of stream", () => {
		// Length says 10 bytes but only 3 follow
		const incomplete = new Uint8Array([10, 1, 2, 3]);
		expect(parseFramedChunk(incomplete)).toBeUndefined();
		expect(() => parseFramedChunk(incomplete, { endOfStream: true })).toThrow(/INVALID_MESSAGE/);
	});
});

describe("chunked OHTTP round-trip", () => {
	it("encrypts and decrypts chunked request/response", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		// Server generates key config
		const serverKeyConfig = await generateKeyConfig(suite, 1);

		// Client
		const client = new ChunkedOHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});

		// Server
		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// Client encapsulates request
		const request = new TextEncoder().encode("GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n");
		const { encapsulatedRequest, context: bytesClient } = await client.encapsulate(request);

		// Server decapsulates
		const { request: decryptedRequest, context: bytesGateway } =
			await server.decapsulate(encapsulatedRequest);

		expect(decryptedRequest).toEqual(request);

		// Server encrypts response
		const response = new TextEncoder().encode("HTTP/1.1 200 OK\r\n\r\nHello");
		const encapsulatedResponse = await bytesGateway.encryptResponse(response);

		// Client decapsulates response
		const decryptedResponse = await bytesClient.decryptResponse(encapsulatedResponse);

		expect(decryptedResponse).toEqual(response);
	});

	it("draws a fresh response nonce on every encryptResponse call", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const serverKeyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, serverKeyConfig);
		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		const { encapsulatedRequest, context: bytesClient } = await client.encapsulate(
			new Uint8Array(0),
		);
		const { context: bytesGateway } = await server.decapsulate(encapsulatedRequest);

		const response = new TextEncoder().encode("same plaintext");
		const one = await bytesGateway.encryptResponse(response);
		const two = await bytesGateway.encryptResponse(response);
		const n = getResponseNonceLength(suite);
		expect(one.subarray(0, n)).not.toEqual(two.subarray(0, n));
		expect(one.subarray(n)).not.toEqual(two.subarray(n));
		expect(await bytesClient.decryptResponse(two)).toEqual(response);
	});

	it("handles empty request and response", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const client = new ChunkedOHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});

		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// Empty request
		const { encapsulatedRequest, context: bytesClient } = await client.encapsulate(
			new Uint8Array(0),
		);

		const { request: decryptedRequest, context: bytesGateway } =
			await server.decapsulate(encapsulatedRequest);

		expect(decryptedRequest).toEqual(new Uint8Array(0));

		// Empty response
		const encapsulatedResponse = await bytesGateway.encryptResponse(new Uint8Array(0));

		const decryptedResponse = await bytesClient.decryptResponse(encapsulatedResponse);

		expect(decryptedResponse).toEqual(new Uint8Array(0));
	});

	it("handles large request requiring multiple chunks", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		// Use small chunk size to force multiple chunks
		const client = new ChunkedOHTTPClient(
			suite,
			{
				keyId: serverKeyConfig.keyId,
				kemId: serverKeyConfig.kemId,
				publicKey: serverKeyConfig.publicKey,
				symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
			},
			{},
		);

		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// Large request (300 bytes = 3 chunks)
		const request = new Uint8Array(300);
		for (let i = 0; i < 300; i++) {
			request[i] = i % 256;
		}

		const { encapsulatedRequest, context: bytesClient } = await client.encapsulate(request);
		const { request: decryptedRequest, context: bytesGateway } =
			await server.decapsulate(encapsulatedRequest);

		expect(decryptedRequest).toEqual(request);

		// Large response
		const response = new Uint8Array(250);
		for (let i = 0; i < 250; i++) {
			response[i] = (i * 7) % 256;
		}

		const encapsulatedResponse = await bytesGateway.encryptResponse(response);

		const decryptedResponse = await bytesClient.decryptResponse(encapsulatedResponse);

		expect(decryptedResponse).toEqual(response);
	});
});

describe("chunked OHTTP streaming API", () => {
	it("allows incremental request construction", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const client = new ChunkedOHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});

		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// Build request incrementally
		const ctx = await client.createRequestContext();

		const chunk1 = new TextEncoder().encode("GET ");
		const chunk2 = new TextEncoder().encode("/path ");
		const chunk3 = new TextEncoder().encode("HTTP/1.1");

		const sealed1 = await ctx.sealChunk(chunk1);
		const sealed2 = await ctx.sealChunk(chunk2);
		const sealed3 = await ctx.sealFinalChunk(chunk3);

		const encapsulatedRequest = concat(
			ctx.header,
			frameChunk(sealed1, false),
			frameChunk(sealed2, false),
			frameChunk(sealed3, true),
		);

		// Server decapsulates
		const { request } = await server.decapsulate(encapsulatedRequest);

		expect(request).toEqual(concat(chunk1, chunk2, chunk3));
	});

	it("allows incremental response construction", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const client = new ChunkedOHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});

		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// Client sends request
		const { encapsulatedRequest, context: bytesClient } = await client.encapsulate(
			new TextEncoder().encode("request"),
		);

		// Server processes and builds response incrementally
		const serverCtx = await server.createRequestContext(
			encapsulatedRequest.slice(0, 39), // Header only (7 + 32 bytes)
		);

		// Server creates response context
		const responseCtx = await serverCtx.createResponseContext();

		// Build response incrementally
		const respChunk1 = new TextEncoder().encode("HTTP/1.1 ");
		const respChunk2 = new TextEncoder().encode("200 OK");

		const sealedResp1 = await responseCtx.sealChunk(respChunk1);
		const sealedResp2 = await responseCtx.sealFinalChunk(respChunk2);

		const encapsulatedResponse = concat(
			responseCtx.responseNonce,
			frameChunk(sealedResp1, false),
			frameChunk(sealedResp2, true),
		);

		// Client decapsulates
		const decryptedResponse = await bytesClient.decryptResponse(encapsulatedResponse);

		expect(decryptedResponse).toEqual(concat(respChunk1, respChunk2));
	});
});

describe("chunk sequence guard", () => {
	const data = new TextEncoder().encode("chunk");

	/** Every context that tracks final-chunk state, each already past its final chunk. */
	async function finishedContexts() {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const serverKeyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});
		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		const clientReq = await client.createRequestContext();
		const sealedReq = await clientReq.sealFinalChunk(data);
		const serverReq = await server.createRequestContext(clientReq.header);
		expect(serverReq.bytesConsumed).toBe(clientReq.header.length);
		expect(await serverReq.openFinalChunk(sealedReq)).toEqual(data);

		const serverResp = await serverReq.createResponseContext();
		await expect(
			clientReq.createResponseContext(serverResp.responseNonce.subarray(1)),
		).rejects.toMatchObject({ code: OHTTPErrorCode.InvalidMessage });
		const sealedResp = await serverResp.sealFinalChunk(data);
		const clientResp = await clientReq.createResponseContext(serverResp.responseNonce);
		expect(await clientResp.openFinalChunk(sealedResp)).toEqual(data);

		// A second request, left untouched, for the failed-open case
		const spareReq = await client.createRequestContext();
		const spareSealed = await spareReq.sealFinalChunk(data);
		const spare = await server.createRequestContext(spareReq.header);

		return {
			client,
			server,
			serverReq,
			spare,
			spareReq,
			spareSealed,
			// [name, another final chunk, a further non-final chunk]
			contexts: [
				[
					"client request seal",
					() => clientReq.sealFinalChunk(data),
					() => clientReq.sealChunk(data),
				],
				[
					"server request open",
					() => serverReq.openFinalChunk(sealedReq),
					() => serverReq.openChunk(sealedReq),
				],
				[
					"server response seal",
					() => serverResp.sealFinalChunk(data),
					() => serverResp.sealChunk(data),
				],
				[
					"client response open",
					() => clientResp.openFinalChunk(sealedResp),
					() => clientResp.openChunk(sealedResp),
				],
			] as const,
		};
	}

	it("rejects a chunk shorter than the AEAD tag as DecryptionFailed", async () => {
		const { spare, spareReq } = await finishedContexts();
		const short = new Uint8Array(AEAD_TAG_SIZE - 1);
		const response = await spareReq.createResponseContext(
			(await spare.createResponseContext()).responseNonce,
		);

		for (const open of [
			spare.openChunk,
			spare.openFinalChunk,
			response.openChunk,
			response.openFinalChunk,
		]) {
			await expect(open(short)).rejects.toThrow(OHTTPErrorCode.DecryptionFailed);
		}
	});

	it("rejects any chunk after the final chunk", async () => {
		const { contexts } = await finishedContexts();

		for (const [name, again, next] of contexts) {
			await expect(again(), name).rejects.toThrow(OHTTPErrorCode.ChunkSequenceError);
			await expect(next(), name).rejects.toThrow(OHTTPErrorCode.ChunkSequenceError);
		}
	});

	it("fails closed when the final chunk fails to decrypt", async () => {
		const { spare, spareSealed } = await finishedContexts();
		const tampered = Uint8Array.from(spareSealed);
		tampered[0] ^= 0x01;

		await expect(spare.openFinalChunk(tampered)).rejects.toThrow(OHTTPErrorCode.DecryptionFailed);
		await expect(spare.openFinalChunk(spareSealed)).rejects.toThrow(
			OHTTPErrorCode.ChunkSequenceError,
		);
	});

	it("fails closed when a response chunk fails to decrypt", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const req = await new ChunkedOHTTPClient(suite, keyConfig).createRequestContext();
		const serverReq = await new ChunkedOHTTPServer([keyConfig]).createRequestContext(req.header);
		const serverRes = await serverReq.createResponseContext();
		const first = await serverRes.sealChunk(data);
		const second = await serverRes.sealChunk(data);
		const res = await req.createResponseContext(serverRes.responseNonce);
		const tampered = Uint8Array.from(first);
		tampered[0] ^= 0x01;

		await expect(res.openChunk(tampered)).rejects.toThrow(OHTTPErrorCode.DecryptionFailed);
		// Opening the next chunk would otherwise succeed and hide the gap
		await expect(res.openChunk(second)).rejects.toThrow(OHTTPErrorCode.ChunkSequenceError);
	});

	it("claims the final request chunk synchronously", async () => {
		const { spare, spareReq, spareSealed } = await finishedContexts();
		const extra = await hpkeOf(spareReq).senderContext.Seal(data);

		const final = spare.openFinalChunk(spareSealed);

		await expect(spare.openChunk(extra)).rejects.toThrow(OHTTPErrorCode.ChunkSequenceError);
		expect(await final).toEqual(data);
	});

	it("keeps HPKE and AEAD keys off the context objects", async () => {
		const { serverReq } = await finishedContexts();
		const responseCtx = await serverReq.createResponseContext();
		for (const ctx of [serverReq, responseCtx]) {
			expect(Object.getOwnPropertySymbols(ctx)).toEqual([]);
		}
		expect(Object.keys(responseCtx).sort()).toEqual([
			"responseNonce",
			"sealChunk",
			"sealFinalChunk",
		]);
	});
});

describe("draft-08 Appendix A test vectors", () => {
	const vector = chunkedVectors.vectors[0];
	if (vector === undefined) {
		throw new Error("No test vector found");
	}

	const suite = () =>
		new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

	/** Gateway side of the draft's exchange, rebuilt from its private key. */
	function draftKeyConfig() {
		const config = parseKeyConfig(hex(vector.keyConfig));
		return importKeyConfig(suite(), vector.keyId, config.publicKey, hex(vector.skR));
	}

	it("parses the draft's key config correctly", () => {
		const config = parseKeyConfig(hex(vector.keyConfig));

		expect(config.keyId).toBe(vector.keyId);
		expect(config.kemId).toBe(vector.kemId);
		// Canonical: what we parsed re-encodes to exactly the draft's bytes.
		expect(toHex(serializeKeyConfig(config))).toBe(vector.keyConfig);
	});

	it("builds the draft's HPKE info string", () => {
		const info = buildRequestInfo(
			vector.keyId,
			vector.kemId,
			vector.kdfId,
			vector.aeadId,
			CHUNKED_REQUEST_LABEL,
		);

		expect(toHex(info)).toBe(vector.info);
	});

	it("decapsulates the draft's encapsulated request", async () => {
		const server = new ChunkedOHTTPServer([await draftKeyConfig()]);

		const { request } = await server.decapsulate(hex(vector.encapsulatedRequest));

		expect(toHex(request)).toBe(vector.request);
	});

	it("opens the draft's request chunks one at a time, in order", async () => {
		const server = new ChunkedOHTTPServer([await draftKeyConfig()]);
		const encapsulated = hex(vector.encapsulatedRequest);
		const ctx = await server.createRequestContext(encapsulated.subarray(0, 39));

		let offset = 39;
		for (const chunk of vector.requestChunks) {
			const parsed = parseFramedChunk(encapsulated.subarray(offset), { endOfStream: true });
			expect(parsed).toBeDefined();
			if (parsed === undefined) throw new Error("unreachable");
			// The vector's `ciphertext` carries its own varint length prefix.
			expect(toHex(encapsulated.subarray(offset, offset + parsed.bytesConsumed))).toBe(
				chunk.ciphertext,
			);
			expect(parsed.isFinal).toBe("final" in chunk);

			const plaintext = parsed.isFinal
				? await ctx.openFinalChunk(parsed.ciphertext)
				: await ctx.openChunk(parsed.ciphertext);
			expect(toHex(plaintext)).toBe(chunk.plaintext);
			offset += parsed.bytesConsumed;
		}
		expect(offset).toBe(encapsulated.length);
	});

	// The response leg derives its key from the request's HPKE context plus the
	// response nonce, so supplying the draft's nonce makes it deterministic.
	// This is what a round-trip test cannot do: if the counter stopped advancing,
	// seal and open would agree on the same reused nonce and the round-trip would
	// still pass, while these vectors would not.
	it("reproduces the draft's response key schedule and every chunk", async () => {
		const keyConfig = await draftKeyConfig();
		const server = new ChunkedOHTTPServer([keyConfig]);
		const ctx = await server.createRequestContext(hex(vector.encapsulatedRequest).subarray(0, 39));

		const { aeadKey, aeadNonce, aead } = await deriveResponseKeys(
			keyConfig.suites[0],
			hpkeOf(ctx).recipientContext,
			hex(vector.enc),
			hex(vector.responseNonce),
			CHUNKED_RESPONSE_LABEL,
		);

		expect(toHex(aeadNonce)).toBe(vector.aeadNonce);

		const framed: Uint8Array[] = [hex(vector.responseNonce)];
		for (const chunk of vector.responseChunks) {
			const isFinal = "final" in chunk;
			expect(toHex(computeChunkNonce(aeadNonce, chunk.counter))).toBe(chunk.chunkNonce);

			const sealed = await sealResponseChunk(
				aead,
				aeadKey,
				aeadNonce,
				chunk.counter,
				hex(chunk.plaintext),
				isFinal,
			);
			const withLength = frameChunk(sealed, isFinal);
			expect(toHex(withLength)).toBe(chunk.ciphertext);
			framed.push(withLength);
		}

		expect(toHex(concat(...framed))).toBe(vector.encapsulatedResponse);
	});
});

describe("message size policy", () => {
	it("should reject oversized buffered plaintext before cryptographic work", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const config = await generateKeyConfig(suite, 1);
		const kdf = KDF_HKDF_SHA256();
		const client = new ChunkedOHTTPClient(suite, config, { maxMessageSize: 1024 });
		const server = new ChunkedOHTTPServer([config], {
			maxMessageSize: 1024,
			responseCrypto: { kdf: () => kdf },
		});
		const { encapsulatedRequest } = await client.encapsulate(new Uint8Array(1));
		const { context } = await server.decapsulate(encapsulatedRequest);
		const setup = vi.spyOn(suite, "SetupSender");
		const extract = vi.spyOn(kdf, "Extract");
		try {
			await expect(client.encapsulate(new Uint8Array(1025))).rejects.toMatchObject({
				code: OHTTPErrorCode.MessageTooLarge,
			});
			await expect(context.encryptResponse(new Uint8Array(1025))).rejects.toMatchObject({
				code: OHTTPErrorCode.MessageTooLarge,
			});
			expect(setup).not.toHaveBeenCalled();
			expect(extract).not.toHaveBeenCalled();
		} finally {
			setup.mockRestore();
			extract.mockRestore();
		}
	});

	const suite = () =>
		new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

	async function keyConfigs() {
		const priv = await generateKeyConfig(suite(), 1);
		return {
			priv,
			pub: {
				keyId: priv.keyId,
				kemId: priv.kemId,
				publicKey: priv.publicKey,
				symmetricAlgorithms: priv.symmetricAlgorithms,
			},
		};
	}

	it.each([-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
		"rejects maxMessageSize %p",
		async (maxMessageSize) => {
			const { priv, pub } = await keyConfigs();

			expect(() => new ChunkedOHTTPClient(suite(), pub, { maxMessageSize })).toThrow(RangeError);
			expect(() => new ChunkedOHTTPServer([priv], { maxMessageSize })).toThrow(RangeError);
		},
	);

	it("uses one fixed interoperable chunk size while splitting larger messages", async () => {
		const { priv, pub } = await keyConfigs();
		const client = new ChunkedOHTTPClient(suite(), pub);
		const server = new ChunkedOHTTPServer([priv]);
		const payload = new Uint8Array(100_000).fill(7);

		const { encapsulatedRequest } = await client.encapsulate(payload);
		const { request } = await server.decapsulate(encapsulatedRequest);

		expect(request).toEqual(payload);
	});

	it("enforces the configured aggregate plaintext limit", async () => {
		const { priv, pub } = await keyConfigs();
		const client = new ChunkedOHTTPClient(suite(), pub, { padding: 0, maxMessageSize: 3 });
		await expect(client.encapsulate(new Uint8Array(4))).rejects.toThrow(/MESSAGE_TOO_LARGE/);

		const context = await client.createRequestContext();
		await context.sealChunk(new Uint8Array(2));
		await expect(context.sealFinalChunk(new Uint8Array(2))).rejects.toThrow(/MESSAGE_TOO_LARGE/);

		const unrestrictedClient = new ChunkedOHTTPClient(suite(), pub);
		const limitedServer = new ChunkedOHTTPServer([priv], { padding: 0, maxMessageSize: 3 });
		const { encapsulatedRequest } = await unrestrictedClient.encapsulate(new Uint8Array(4));
		await expect(limitedServer.decapsulate(encapsulatedRequest)).rejects.toThrow(
			/MESSAGE_TOO_LARGE/,
		);
	});
});

describe("chunked OHTTP error handling", () => {
	// A gateway must not emit a response its client rejects for oversized headers.
	it("rejects response headers over the metadata limit", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const { init } = await new ChunkedOHTTPClient(suite, keyConfig).encapsulateRequest(
			new Request("https://example.com"),
		);
		const { context } = await new ChunkedOHTTPServer([keyConfig]).decapsulateRequest(
			new Request("https://gateway.example", init),
		);
		const response = await context.encapsulateResponse(
			new Response(null, { headers: { "x-big": "a".repeat(70_000) } }),
		);
		// Read the stream directly: Chromium's arrayBuffer() masks its error as "Failed to fetch".
		const reader = (response.body as ReadableStream<Uint8Array>).getReader();
		const drain = async () => {
			while (!(await reader.read()).done) {}
		};
		await expect(drain()).rejects.toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.MessageTooLarge }),
		);
	});

	it("rejects corrupted chunk ciphertext", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const client = new ChunkedOHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});

		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		const { encapsulatedRequest } = await client.encapsulate(new Uint8Array([1, 2, 3]));

		// Corrupt the ciphertext
		const corrupted = new Uint8Array(encapsulatedRequest);
		corrupted[corrupted.length - 1] ^= 0xff;

		await expect(server.decapsulate(corrupted)).rejects.toThrow(OHTTPError);
	});

	it("rejects response with wrong AAD on final chunk", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const client = new ChunkedOHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});

		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// Create valid request
		const { encapsulatedRequest, context: bytesClient } = await client.encapsulate(
			new Uint8Array([1, 2, 3]),
		);

		// Server processes
		const serverReq = await server.createRequestContext(encapsulatedRequest.subarray(0, 39));

		// Build malformed response: seal non-final but frame as final
		const responseCtx = await serverReq.createResponseContext();
		const sealedWrongAad = await responseCtx.sealChunk(new Uint8Array([4, 5, 6])); // non-final AAD

		const malformedResponse = concat(
			responseCtx.responseNonce,
			frameChunk(sealedWrongAad, true), // but framed as final
		);

		// Client should reject
		await expect(bytesClient.decryptResponse(malformedResponse)).rejects.toThrow(OHTTPError);
	});

	it("supports custom labels", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

		const serverKeyConfig = await generateKeyConfig(suite, 1);

		const customRequestLabel = "custom/request";
		const customResponseLabel = "custom/response";

		const client = new ChunkedOHTTPClient(
			suite,
			{
				keyId: serverKeyConfig.keyId,
				kemId: serverKeyConfig.kemId,
				publicKey: serverKeyConfig.publicKey,
				symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
			},
			{ requestLabel: customRequestLabel, responseLabel: customResponseLabel },
		);

		const server = new ChunkedOHTTPServer([serverKeyConfig], {
			requestLabel: customRequestLabel,
			responseLabel: customResponseLabel,
		});

		const request = new Uint8Array([1, 2, 3]);
		const { encapsulatedRequest, context: bytesClient } = await client.encapsulate(request);

		const { request: decrypted, context: bytesGateway } =
			await server.decapsulate(encapsulatedRequest);

		expect(decrypted).toEqual(request);

		const response = new Uint8Array([4, 5, 6]);
		const encapsulatedResponse = await bytesGateway.encryptResponse(response);

		const decryptedResponse = await bytesClient.decryptResponse(encapsulatedResponse);

		expect(decryptedResponse).toEqual(response);
	});
});

describe("chunk nonce computation", () => {
	it("computes nonce correctly for counter 0", () => {
		const baseNonce = new Uint8Array([
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
		]);
		const nonce = computeChunkNonce(baseNonce, 0);
		expect(nonce).toEqual(baseNonce);
	});

	it("computes nonce correctly for counter 1", () => {
		const baseNonce = new Uint8Array([
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		]);
		const nonce = computeChunkNonce(baseNonce, 1);
		expect(nonce[11]).toBe(0x01);
		expect(nonce.slice(0, 11)).toEqual(new Uint8Array(11));
	});

	it("computes nonce correctly for counter 256", () => {
		const baseNonce = new Uint8Array([
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		]);
		const nonce = computeChunkNonce(baseNonce, 256);
		expect(nonce[10]).toBe(0x01);
		expect(nonce[11]).toBe(0x00);
	});

	it("computes nonce correctly for max counter (2^32 - 1)", () => {
		const baseNonce = new Uint8Array([
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		]);
		const maxCounter = 2 ** 32 - 1;
		const nonce = computeChunkNonce(baseNonce, maxCounter);
		expect(nonce[8]).toBe(0xff);
		expect(nonce[9]).toBe(0xff);
		expect(nonce[10]).toBe(0xff);
		expect(nonce[11]).toBe(0xff);
	});
});

describe("varint edge cases", () => {
	it("frames and parses 2-byte varint (length 64)", () => {
		const data = new Uint8Array(64).fill(0xab);
		const framed = frameChunk(data, false);
		expect(framed[0]).toBe(0x40);
		expect(framed[1]).toBe(0x40);
		const parsed = parseFramedChunk(framed, { endOfStream: true });
		expect(parsed?.ciphertext).toEqual(data);
		expect(parsed?.isFinal).toBe(false);
	});

	it("frames and parses 4-byte varint (length 16384)", () => {
		const data = new Uint8Array(16384).fill(0xcd);
		const framed = frameChunk(data, false);
		expect((framed[0] ?? 0) & 0xc0).toBe(0x80);
		const parsed = parseFramedChunk(framed, { endOfStream: true });
		expect(parsed?.ciphertext).toEqual(data);
		expect(parsed?.isFinal).toBe(false);
	});

	it("returns undefined for a varint split across reads", () => {
		// 2-, 4- and 8-byte varint markers with the rest still in flight
		for (const incomplete of [[0x40], [0x80, 0, 0], [0xc0, 0, 0, 0, 0, 0, 0]]) {
			expect(parseFramedChunk(new Uint8Array(incomplete))).toBeUndefined();
			expect(() => parseFramedChunk(new Uint8Array(incomplete), { endOfStream: true })).toThrow(
				/INVALID_MESSAGE/,
			);
		}
	});

	it("returns undefined for truncated chunk data", () => {
		const truncated = new Uint8Array([10, 1, 2, 3, 4, 5]);
		expect(parseFramedChunk(truncated)).toBeUndefined();
	});
});

describe("draft-08 chunk validation (regression)", () => {
	const newPair = async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, {
			keyId: keyConfig.keyId,
			kemId: keyConfig.kemId,
			publicKey: keyConfig.publicKey,
			symmetricAlgorithms: keyConfig.symmetricAlgorithms,
		});
		const server = new ChunkedOHTTPServer([keyConfig]);
		return { client, server };
	};

	// A message is complete only once a final (0-length prefix) chunk is decrypted.
	it("rejects a stream that ends without a final chunk", async () => {
		const { client, server } = await newPair();
		const ctx = await client.createRequestContext();
		const sealed = await ctx.sealChunk(new Uint8Array([1, 2, 3]));
		const truncated = concat(ctx.header, frameChunk(sealed, false)); // no final marker
		await expect(server.decapsulate(truncated)).rejects.toThrow(OHTTPError);
	});

	// A non-final chunk MUST NOT contain a zero-length plaintext.
	it("rejects a non-final chunk with zero-length plaintext", async () => {
		const { client } = await newPair();
		const ctx = await client.createRequestContext();
		await expect(ctx.sealChunk(new Uint8Array(0))).rejects.toThrow(/CHUNK_LIMIT_EXCEEDED/);
	});

	it("rejects an empty non-final chunk on manual open, like the stream path", async () => {
		const { client, server } = await newPair();
		const clientReq = await client.createRequestContext();
		const serverReq = await server.createRequestContext(clientReq.header);
		const emptySealed = await hpkeOf(clientReq).senderContext.Seal(new Uint8Array(0));
		await expect(serverReq.openChunk(emptySealed)).rejects.toThrow(/CHUNK_LIMIT_EXCEEDED/);
	});
});

describe("chunked OHTTP with streaming BHTTP (Request/Response API)", () => {
	function finiteBody(totalChunks: number) {
		let pulls = 0;
		let cancelled = false;
		return {
			stream: new ReadableStream<Uint8Array>({
				pull(controller) {
					if (pulls >= totalChunks) {
						controller.close();
						return;
					}
					pulls++;
					controller.enqueue(new Uint8Array(64 * 1024));
				},
				cancel() {
					cancelled = true;
				},
			}),
			get pulls() {
				return pulls;
			},
			get cancelled() {
				return cancelled;
			},
		};
	}

	async function waitForCancellation(source: { readonly cancelled: boolean }): Promise<void> {
		await expect.poll(() => source.cancelled).toBe(true);
	}

	async function observeReadAhead(): Promise<void> {
		await new Promise((resolve) => setTimeout(resolve, 100));
	}

	it("keeps client upload read-ahead bounded and propagates cancellation", async () => {
		const cipherSuite = new CipherSuite(
			KEM_DHKEM_X25519_HKDF_SHA256,
			KDF_HKDF_SHA256,
			AEAD_AES_128_GCM,
		);
		const keyConfig = await generateKeyConfig(cipherSuite, 1);
		const client = new ChunkedOHTTPClient(cipherSuite, keyConfig);
		const source = finiteBody(100);

		const { init } = await client.encapsulateRequest(
			new Request("https://target.example.com/upload", {
				method: "POST",
				body: source.stream,
				duplex: "half",
			} as RequestInit & { duplex: "half" }),
		);

		await observeReadAhead();
		expect(source.pulls).toBeLessThanOrEqual(4);
		await (init.body as ReadableStream<Uint8Array>).cancel("network stopped");
		await waitForCancellation(source);
		expect(source.cancelled).toBe(true);
	});

	it("keeps server response read-ahead bounded and propagates cancellation", async () => {
		const cipherSuite = new CipherSuite(
			KEM_DHKEM_X25519_HKDF_SHA256,
			KDF_HKDF_SHA256,
			AEAD_AES_128_GCM,
		);
		const keyConfig = await generateKeyConfig(cipherSuite, 1);
		const client = new ChunkedOHTTPClient(cipherSuite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig]);
		const { init } = await client.encapsulateRequest(new Request("https://target.example.com/"));
		const { context } = await server.decapsulateRequest(
			new Request("https://gateway.example.com/", init),
		);
		const source = finiteBody(100);

		const response = await context.encapsulateResponse(new Response(source.stream));

		await observeReadAhead();
		expect(source.pulls).toBeLessThanOrEqual(4);
		await response.body?.cancel("network stopped");
		await waitForCancellation(source);
		expect(source.cancelled).toBe(true);
	});

	function streamThenWait(bytes: Uint8Array, cancelError?: Error) {
		let markWaiting!: () => void;
		let release!: () => void;
		const waiting = new Promise<void>((resolve) => {
			markWaiting = resolve;
		});
		const blocked = new Promise<void>((resolve) => {
			release = resolve;
		});
		let sent = false;

		return {
			waiting,
			stream: new ReadableStream<Uint8Array>({
				pull(controller) {
					if (!sent) {
						sent = true;
						controller.enqueue(bytes);
						return;
					}
					markWaiting();
					return blocked;
				},
				cancel() {
					release();
					if (cancelError) throw cancelError;
				},
			}),
		};
	}

	it.each(["request", "response"] as const)(
		"should handle rejecting cancellation during %s setup",
		async (direction) => {
			const suite = new CipherSuite(
				KEM_DHKEM_X25519_HKDF_SHA256,
				KDF_HKDF_SHA256,
				AEAD_AES_128_GCM,
			);
			const config = await generateKeyConfig(suite, 1);
			const client = new ChunkedOHTTPClient(suite, config);
			const server = new ChunkedOHTTPServer([config]);
			const { init, context } = await client.encapsulateRequest(
				new Request("https://example.com/"),
			);
			await collectStream(init.body as ReadableStream<Uint8Array>);
			const source = streamThenWait(new Uint8Array(1), new Error("cancel failed"));
			const controller = new AbortController();
			const reason = new Error("operation stopped");
			const options = { signal: controller.signal };
			const result =
				direction === "request"
					? server.decapsulateRequest(
							new Request("https://gateway.example/", {
								method: "POST",
								headers: { "Content-Type": MediaType.CHUNKED_REQUEST },
								body: source.stream,
								duplex: "half",
							} as RequestInit & { duplex: "half" }),
							options,
						)
					: context.decapsulateResponse(
							new Response(source.stream, {
								headers: { "Content-Type": MediaType.CHUNKED_RESPONSE },
							}),
							options,
						);
			const rejected = expect(result).rejects.toBe(reason);
			await source.waiting;

			controller.abort(reason);

			await rejected;
			expect(source.stream.locked).toBe(false);
			// Let Vitest catch unhandled cancellation rejections.
			await new Promise((resolve) => setTimeout(resolve, 0));
		},
	);

	it("propagates an operation abort reason while reading a request", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig]);
		const { init } = await client.encapsulateRequest(
			new Request("https://example.com/", { method: "POST", body: "payload" }),
		);
		const relayRequest = new Request("https://gateway.example/", init);
		const controller = new AbortController();
		const reason = new Error("operation stopped");
		controller.abort(reason);

		await expect(
			server.decapsulateRequest(relayRequest, { signal: controller.signal }),
		).rejects.toBe(reason);
	});

	it("propagates an abort while reading the rest of the request header", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig]);
		const header = (await client.createRequestContext()).header;
		const source = streamThenWait(header.subarray(0, 7));
		const request = new Request("https://gateway.example/", {
			method: "POST",
			headers: { "Content-Type": MediaType.CHUNKED_REQUEST },
			body: source.stream,
			duplex: "half",
		} as RequestInit & { duplex: "half" });
		const controller = new AbortController();
		const reason = new Error("header read stopped");

		const result = server.decapsulateRequest(request, { signal: controller.signal });
		await source.waiting;
		controller.abort(reason);

		await expect(result).rejects.toBe(reason);
	});

	it("propagates an abort after the request header is parsed", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig]);
		const source = streamThenWait((await client.createRequestContext()).header);
		const request = new Request("https://gateway.example/", {
			method: "POST",
			headers: { "Content-Type": MediaType.CHUNKED_REQUEST },
			body: source.stream,
			duplex: "half",
		} as RequestInit & { duplex: "half" });
		const controller = new AbortController();
		const reason = new Error("request body stopped");

		const result = server.decapsulateRequest(request, { signal: controller.signal });
		await source.waiting;
		controller.abort(reason);

		await expect(result).rejects.toBe(reason);
	});

	it("propagates an abort after the response nonce is parsed", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const { context } = await client.encapsulateRequest(new Request("https://example.com/"));
		const source = streamThenWait(new Uint8Array(16));
		const response = new Response(source.stream, {
			headers: { "Content-Type": MediaType.CHUNKED_RESPONSE },
		});
		const controller = new AbortController();
		const reason = new Error("response body stopped");

		const result = context.decapsulateResponse(response, { signal: controller.signal });
		await source.waiting;
		controller.abort(reason);

		await expect(result).rejects.toBe(reason);
	});

	it("encapsulates and decapsulates HTTP Request with body", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const serverKeyConfig = await generateKeyConfig(suite, 0x01);

		const client = new ChunkedOHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});
		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// Create a request with body
		const originalRequest = new Request("https://example.com/api/test?q=hello", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ message: "hello world" }),
		});

		// Client encapsulates
		const { init, context } = await client.encapsulateRequest(originalRequest);

		expect(init.method).toBe("POST");
		expect((init.headers as Record<string, string>)["Content-Type"]).toBe(
			"message/ohttp-chunked-req",
		);
		expect(init.redirect).toBe("manual");

		// Simulate relay forwarding to gateway (server decapsulates)
		const relayRequest = new Request("https://relay.example.com/ohttp", init);
		const { request: innerRequest, context: serverContext } =
			await server.decapsulateRequest(relayRequest);

		// Verify inner request
		expect(innerRequest.method).toBe("POST");
		expect(innerRequest.url).toBe("https://example.com/api/test?q=hello");
		expect(innerRequest.headers.get("Content-Type")).toBe("application/json");
		const innerBody = await innerRequest.text();
		expect(JSON.parse(innerBody)).toEqual({ message: "hello world" });

		// Server creates response
		const serverResponse = new Response(JSON.stringify({ status: "ok" }), {
			status: 200,
			headers: { "Content-Type": "application/json" },
		});

		// Server encapsulates response
		const encapsulatedResponse = await serverContext.encapsulateResponse(serverResponse);
		expect(encapsulatedResponse.headers.get("Content-Type")).toBe("message/ohttp-chunked-res");

		// Client decapsulates response
		const finalResponse = await context.decapsulateResponse(encapsulatedResponse);

		expect(finalResponse.status).toBe(200);
		expect(finalResponse.headers.get("Content-Type")).toBe("application/json");
		const responseBody = await finalResponse.text();
		expect(JSON.parse(responseBody)).toEqual({ status: "ok" });
	});

	it("streams the response to a request encapsulated from bytes", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 0x01);
		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig], { padding: 0 });

		// Browsers drop Date from a Request, so these bytes are built from fields
		const encoder = new BHttpRequestStreamEncoder();
		const date = "Sun, 20 Dec 2026 00:00:00 GMT";
		const binaryRequest = concat(
			encoder.encodePreamble("GET", "https", "example.com", "/events", new Headers({ date })),
			encoder.encodeEnd(),
		);
		const exchange = async () => {
			const { encapsulatedRequest, context } = await client.encapsulate(binaryRequest);
			const { request, context: serverContext } = await server.decapsulateRequest(
				new Request("https://relay.example.com/ohttp", {
					method: "POST",
					headers: { "Content-Type": MediaType.CHUNKED_REQUEST },
					body: encapsulatedRequest,
				}),
			);
			expect(request.url).toBe("https://example.com/events");
			return { context, serverContext };
		};

		// The first write is readable while the response is still open
		const { context, serverContext } = await exchange();
		const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>();
		const writer = writable.getWriter();
		void writer.write(new Uint8Array([1]));
		const response = await context.decapsulateResponse(
			await serverContext.encapsulateResponse(new Response(readable)),
		);
		const reader = response.body?.getReader();
		expect((await reader?.read())?.value).toEqual(new Uint8Array([1]));
		void writer.close();
		expect((await reader?.read())?.done).toBe(true);

		// Without its final chunk (a zero length and an empty sealed chunk) it fails
		const cut = await exchange();
		const sealed = new Uint8Array(
			await (await cut.serverContext.encapsulateResponse(new Response("hi"))).arrayBuffer(),
		);
		const truncated = new Response(sealed.subarray(0, -(1 + AEAD_TAG_SIZE)), {
			headers: { "Content-Type": MediaType.CHUNKED_RESPONSE },
		});
		await expect(
			cut.context.decapsulateResponse(truncated).then((res) => res.arrayBuffer()),
		).rejects.toBeInstanceOf(OHTTPError);
	});

	it.skipIf(!supportsChaCha20Poly1305)(
		"streams a response through a responseCrypto override (ChaCha20 via noble)",
		async () => {
			// Exercises createResponseEncryptTransform/createResponseDecryptTransform
			// with an override, so the streaming path keeps honoring responseCrypto.
			const suite = new CipherSuite(
				KEM_DHKEM_X25519_HKDF_SHA256,
				KDF_HKDF_SHA256,
				AEAD_ChaCha20Poly1305,
			);
			const serverKeyConfig = await generateKeyConfig(suite, 0x01);

			const responseCrypto = { kdf: NobleKDF_HKDF_SHA256, aead: NobleAEAD_ChaCha20Poly1305 };
			const client = new ChunkedOHTTPClient(
				suite,
				{
					keyId: serverKeyConfig.keyId,
					kemId: serverKeyConfig.kemId,
					publicKey: serverKeyConfig.publicKey,
					symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
				},
				{ responseCrypto },
			);
			const server = new ChunkedOHTTPServer([serverKeyConfig], {
				responseCrypto,
			});

			const originalRequest = new Request("https://example.com/api/test", {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ message: "hello world" }),
			});

			const { init, context } = await client.encapsulateRequest(originalRequest);
			const relayRequest = new Request("https://relay.example.com/ohttp", init);
			const { request: innerRequest, context: serverContext } =
				await server.decapsulateRequest(relayRequest);
			expect(JSON.parse(await innerRequest.text())).toEqual({ message: "hello world" });

			// Large body forces multiple streamed chunks through the transforms.
			const big = "x".repeat(500);
			const serverResponse = new Response(JSON.stringify({ status: "ok", big }), {
				status: 200,
				headers: { "Content-Type": "application/json" },
			});
			const encapsulatedResponse = await serverContext.encapsulateResponse(serverResponse);
			const finalResponse = await context.decapsulateResponse(encapsulatedResponse);

			expect(finalResponse.status).toBe(200);
			expect(JSON.parse(await finalResponse.text())).toEqual({ status: "ok", big });
		},
	);

	it("encapsulates and decapsulates HTTP Request without body", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const serverKeyConfig = await generateKeyConfig(suite, 0x01);

		const client = new ChunkedOHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});
		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// Create a GET request (no body)
		const originalRequest = new Request("https://example.com/resource", {
			method: "GET",
			headers: { Accept: "text/plain" },
		});

		// Client encapsulates
		const { init, context } = await client.encapsulateRequest(originalRequest);

		// Server decapsulates
		const relayRequest = new Request("https://relay.example.com/ohttp", init);
		const { request: innerRequest, context: serverContext } =
			await server.decapsulateRequest(relayRequest);

		expect(innerRequest.method).toBe("GET");
		expect(innerRequest.url).toBe("https://example.com/resource");
		expect(innerRequest.headers.get("Accept")).toBe("text/plain");

		// Server creates empty response
		const serverResponse = new Response(null, {
			status: 204,
		});

		// Server encapsulates response
		const encapsulatedResponse = await serverContext.encapsulateResponse(serverResponse);

		// Client decapsulates response
		const finalResponse = await context.decapsulateResponse(encapsulatedResponse);

		expect(finalResponse.status).toBe(204);
	});

	it("handles large request body", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const serverKeyConfig = await generateKeyConfig(suite, 0x01);

		// Use small chunk size to test chunking
		const client = new ChunkedOHTTPClient(
			suite,
			{
				keyId: serverKeyConfig.keyId,
				kemId: serverKeyConfig.kemId,
				publicKey: serverKeyConfig.publicKey,
				symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
			},
			{},
		);
		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// Create request with body larger than chunk size
		const largeBody = "x".repeat(500);
		const originalRequest = new Request("https://example.com/upload", {
			method: "POST",
			body: largeBody,
		});

		// Roundtrip
		const { init, context } = await client.encapsulateRequest(originalRequest);

		const relayRequest = new Request("https://relay.example.com/ohttp", init);
		const { request: innerRequest, context: serverContext } =
			await server.decapsulateRequest(relayRequest);

		const receivedBody = await innerRequest.text();
		expect(receivedBody).toBe(largeBody);

		// Large response
		const largeResponseBody = "y".repeat(500);
		const serverResponse = new Response(largeResponseBody, { status: 200 });
		const encapsulatedResponse = await serverContext.encapsulateResponse(serverResponse);
		const finalResponse = await context.decapsulateResponse(encapsulatedResponse);

		expect(await finalResponse.text()).toBe(largeResponseBody);
	});

	it("streams large body with integrity", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const serverKeyConfig = await generateKeyConfig(suite, 0x01);

		// Small chunk size to force many OHTTP chunks
		const client = new ChunkedOHTTPClient(
			suite,
			{
				keyId: serverKeyConfig.keyId,
				kemId: serverKeyConfig.kemId,
				publicKey: serverKeyConfig.publicKey,
				symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
			},
			{},
		);
		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// 1MB body
		const bodySize = 1024 * 1024;
		const originalBody = new Uint8Array(bodySize);
		for (let i = 0; i < bodySize; i++) {
			originalBody[i] = i % 256;
		}

		const originalRequest = new Request("https://example.com/upload", {
			method: "POST",
			body: originalBody,
		});

		// Encapsulate and decapsulate
		const { init, context } = await client.encapsulateRequest(originalRequest);

		const relayRequest = new Request("https://relay.example.com/ohttp", init);
		const { request: innerRequest, context: serverContext } =
			await server.decapsulateRequest(relayRequest);

		// Read body incrementally
		const reader = innerRequest.body?.getReader();
		if (!reader) throw new Error("expected reader");

		let totalReceived = 0;
		const chunks: Uint8Array[] = [];

		// eslint-disable-next-line no-constant-condition
		while (true) {
			const { done, value } = await reader.read();
			if (done) break;
			chunks.push(value);
			totalReceived += value.length;
		}

		expect(totalReceived).toBe(bodySize);

		// Verify content integrity
		const received = concat(...chunks);
		expect(received).toEqual(originalBody);

		// Response with large body
		const responseBody = new Uint8Array(bodySize);
		for (let i = 0; i < bodySize; i++) {
			responseBody[i] = (255 - i) % 256;
		}

		const serverResponse = new Response(responseBody, { status: 200 });
		const encapsulatedResponse = await serverContext.encapsulateResponse(serverResponse);
		const finalResponse = await context.decapsulateResponse(encapsulatedResponse);

		// Read response body
		const responseReader = finalResponse.body?.getReader();
		if (!responseReader) throw new Error("expected responseReader");

		let responseTotalReceived = 0;
		const responseChunks: Uint8Array[] = [];

		// eslint-disable-next-line no-constant-condition
		while (true) {
			const { done, value } = await responseReader.read();
			if (done) break;
			responseChunks.push(value);
			responseTotalReceived += value.length;
		}

		expect(responseTotalReceived).toBe(bodySize);

		const receivedResponse = concat(...responseChunks);
		expect(receivedResponse).toEqual(responseBody);
	}, 30000);

	it("handles body with patterned data", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const serverKeyConfig = await generateKeyConfig(suite, 0x01);

		const client = new ChunkedOHTTPClient(
			suite,
			{
				keyId: serverKeyConfig.keyId,
				kemId: serverKeyConfig.kemId,
				publicKey: serverKeyConfig.publicKey,
				symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
			},
			{},
		);
		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// Create body with pattern to verify content integrity
		const chunkCount = 10;
		const chunkSize = 100;
		const fullBody = new Uint8Array(chunkCount * chunkSize);
		for (let i = 0; i < chunkCount; i++) {
			fullBody.fill(i, i * chunkSize, (i + 1) * chunkSize);
		}

		const originalRequest = new Request("https://example.com/stream", {
			method: "POST",
			body: fullBody,
		});

		const { init, context } = await client.encapsulateRequest(originalRequest);

		const relayRequest = new Request("https://relay.example.com/ohttp", init);
		const { request: innerRequest, context: serverContext } =
			await server.decapsulateRequest(relayRequest);

		// Verify all chunks received correctly
		const receivedBody = await innerRequest.arrayBuffer();
		const received = new Uint8Array(receivedBody);

		expect(received.length).toBe(chunkCount * chunkSize);

		// Verify each chunk's content
		for (let i = 0; i < chunkCount; i++) {
			const chunkStart = i * chunkSize;
			for (let j = 0; j < chunkSize; j++) {
				expect(received[chunkStart + j]).toBe(i);
			}
		}

		// Complete roundtrip with patterned response
		const responseBody = new Uint8Array(250);
		for (let i = 0; i < 5; i++) {
			responseBody.fill(i + 100, i * 50, (i + 1) * 50);
		}

		const serverResponse = new Response(responseBody, { status: 200 });
		const encapsulatedResponse = await serverContext.encapsulateResponse(serverResponse);
		const finalResponse = await context.decapsulateResponse(encapsulatedResponse);

		const finalResponseBody = new Uint8Array(await finalResponse.arrayBuffer());
		expect(finalResponseBody.length).toBe(250);

		// Verify response pattern
		for (let i = 0; i < 5; i++) {
			for (let j = 0; j < 50; j++) {
				expect(finalResponseBody[i * 50 + j]).toBe(i + 100);
			}
		}
	});
});

describe("chunked OHTTP tolerates fragmented reads (regression)", () => {
	// Re-chunk a byte stream into fixed-size reads, simulating arbitrary network
	// delivery boundaries (TCP segments, fetch() body chunks) that do not align
	// to OHTTP frame boundaries. The final chunk (length-0 marker) is delimited
	// by end-of-stream, so a decoder that decrypts it eagerly truncates it when
	// it arrives split across reads — this guards against that regression.
	function refragment(
		stream: ReadableStream<Uint8Array>,
		size: number,
	): ReadableStream<Uint8Array> {
		const reader = stream.getReader();
		let pending = new Uint8Array(0);
		let upstreamDone = false;
		return new ReadableStream<Uint8Array>({
			async pull(controller) {
				while (pending.length < size && !upstreamDone) {
					const { done, value } = await reader.read();
					if (done) {
						upstreamDone = true;
						break;
					}
					pending = concat(pending, value);
				}
				if (pending.length === 0) {
					controller.close();
					return;
				}
				const n = Math.min(size, pending.length);
				controller.enqueue(pending.slice(0, n));
				pending = pending.slice(n);
			},
		});
	}

	it.each([1, 7, 64, 1500])(
		"decrypts request and response split into %i-byte reads",
		async (readSize) => {
			const suite = new CipherSuite(
				KEM_DHKEM_X25519_HKDF_SHA256,
				KDF_HKDF_SHA256,
				AEAD_AES_128_GCM,
			);
			const keyConfig = await generateKeyConfig(suite, 0x01);
			// The bodies span multiple standard-sized frames, including a final
			// frame likely to straddle a read boundary.
			const client = new ChunkedOHTTPClient(
				suite,
				{
					keyId: keyConfig.keyId,
					kemId: keyConfig.kemId,
					publicKey: keyConfig.publicKey,
					symmetricAlgorithms: keyConfig.symmetricAlgorithms,
				},
				{},
			);
			const server = new ChunkedOHTTPServer([keyConfig]);

			const reqBody = `request-${"a".repeat(500)}`;
			const { init, context } = await client.encapsulateRequest(
				new Request("https://example.com/api", {
					method: "POST",
					headers: { "Content-Type": "text/plain" },
					body: reqBody,
				}),
			);
			const relayRequest = new Request("https://relay.example.com/ohttp", {
				...init,
				body: refragment(init.body as ReadableStream<Uint8Array>, readSize),
			});
			const { request: innerRequest, context: serverContext } =
				await server.decapsulateRequest(relayRequest);
			expect(await innerRequest.text()).toBe(reqBody);

			const resBody = `response-${"b".repeat(500)}`;
			const encapsulatedResponse = await serverContext.encapsulateResponse(
				new Response(resBody, { status: 200 }),
			);
			const fragmentedResponse = new Response(
				refragment(encapsulatedResponse.body as ReadableStream<Uint8Array>, readSize),
				{ status: encapsulatedResponse.status, headers: encapsulatedResponse.headers },
			);
			const finalResponse = await context.decapsulateResponse(fragmentedResponse);
			expect(await finalResponse.text()).toBe(resBody);
		},
	);
});

describe("received frame size limits (DoS regression)", () => {
	const encodeVarint4 = (n: number): Uint8Array =>
		new Uint8Array([0x80 | ((n >> 24) & 0x3f), (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);

	it("parseFramedChunk rejects a frame larger than the cap instead of waiting for it", () => {
		// 1 GiB declared, one byte present.
		const hostile = concat(encodeVarint4(0x3fffffff), new Uint8Array([0x00]));
		expect(() => parseFramedChunk(hostile, { endOfStream: true })).toThrow(OHTTPError);
		expect(() => parseFramedChunk(hostile, { endOfStream: true })).toThrow(/CHUNK_LIMIT_EXCEEDED/);
	});

	it("parseFramedChunk returns undefined for an incomplete frame under the cap", () => {
		const frame = concat(encodeVarint4(4096), new Uint8Array(10));
		expect(parseFramedChunk(frame)).toBeUndefined();
	});

	it("parseFramedChunk accepts a frame exactly at the cap", () => {
		const size = DEFAULT_MAX_FRAME_SIZE;
		const frame = concat(encodeVarint4(size), new Uint8Array(size));
		const parsed = parseFramedChunk(frame);
		expect(parsed?.isFinal).toBe(false);
		expect(parsed?.ciphertext.length).toBe(size);
	});

	it("the decrypt stream rejects an oversized declared frame length", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig]);

		const { encapsulatedRequest } = await client.encapsulate(
			new ReadableStream({
				start(c) {
					c.enqueue(new TextEncoder().encode("hello"));
					c.close();
				},
			}),
		);

		// Keep the real header, replace the body with one hostile frame header.
		const header = await collectHeader(encapsulatedRequest);
		const hostile = concat(header, encodeVarint4(0x3fffffff), new Uint8Array([0x00]));

		await expect(server.decapsulate(hostile)).rejects.toThrow(/CHUNK_LIMIT_EXCEEDED/);
	});

	it("the decrypt stream bounds the final chunk, which has no declared length", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig]);

		const { encapsulatedRequest } = await client.encapsulate(
			new ReadableStream({
				start(c) {
					c.enqueue(new TextEncoder().encode("hello"));
					c.close();
				},
			}),
		);
		const header = await collectHeader(encapsulatedRequest);

		// 0-length marker opens the final chunk, then just keep sending.
		const flood = new Uint8Array(DEFAULT_MAX_FRAME_SIZE + 1);
		const hostile = concat(header, new Uint8Array([0x00]), flood);

		await expect(server.decapsulate(hostile)).rejects.toThrow(/CHUNK_LIMIT_EXCEEDED/);
	});

	it("parseFramedChunk bounds the final chunk too", () => {
		const oversized = concat(new Uint8Array([0x00]), new Uint8Array(DEFAULT_MAX_FRAME_SIZE + 1));
		// Rejected as soon as it is over the cap, before end of stream
		expect(() => parseFramedChunk(oversized)).toThrow(/CHUNK_LIMIT_EXCEEDED/);
		const atCap = concat(new Uint8Array([0x00]), new Uint8Array(DEFAULT_MAX_FRAME_SIZE));
		expect(parseFramedChunk(atCap, { endOfStream: true })?.isFinal).toBe(true);
	});

	it("parseFramedChunk waits for end of stream before returning a final chunk", () => {
		const partial = concat(new Uint8Array([0x00]), new Uint8Array(10));
		expect(parseFramedChunk(partial)).toBeUndefined();
		expect(parseFramedChunk(partial, { endOfStream: true })?.ciphertext.length).toBe(10);
	});

	it("messages above one frame round-trip as standard-sized chunks", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig]);
		const payload = new Uint8Array(DEFAULT_MAX_FRAME_SIZE + 100).fill(0x5a);
		const { encapsulatedRequest } = await client.encapsulate(payload);
		const { request } = await server.decapsulate(encapsulatedRequest);
		expect(request).toEqual(payload);
	});
});

/** Read the encapsulated request header (7 bytes + Nenc for X25519). */
async function collectHeader(encapsulatedRequest: Uint8Array): Promise<Uint8Array> {
	return encapsulatedRequest.subarray(0, 7 + 32);
}

describe("non-minimal varint framing", () => {
	// RFC 9000 permits a value to be encoded in any of the four varint widths, so
	// the same frame length has up to four wire encodings and all decode alike.
	it("accepts a non-minimal 2-byte final-chunk marker", () => {
		const frame = concat(new Uint8Array([0x40, 0x00]), new Uint8Array([1, 2, 3]));
		const parsed = parseFramedChunk(frame, { endOfStream: true });
		expect(parsed?.isFinal).toBe(true);
		expect(parsed?.ciphertext).toEqual(new Uint8Array([1, 2, 3]));
		expect(parsed?.bytesConsumed).toBe(frame.length);
	});

	it("accepts a non-minimal 4-byte final-chunk marker", () => {
		const parsed = parseFramedChunk(new Uint8Array([0x80, 0x00, 0x00, 0x00]), {
			endOfStream: true,
		});
		expect(parsed?.isFinal).toBe(true);
		expect(parsed?.ciphertext).toEqual(new Uint8Array(0));
		expect(parsed?.bytesConsumed).toBe(4);
	});

	it("accepts a non-minimal 8-byte final-chunk marker", () => {
		const parsed = parseFramedChunk(new Uint8Array([0xc0, 0, 0, 0, 0, 0, 0, 0]), {
			endOfStream: true,
		});
		expect(parsed?.isFinal).toBe(true);
		expect(parsed?.ciphertext).toEqual(new Uint8Array(0));
		expect(parsed?.bytesConsumed).toBe(8);
	});

	it("accepts a non-minimal encoding of a small non-final length", () => {
		const payload = new Uint8Array([9, 8, 7, 6, 5]);
		const frame = concat(encodeVarint(5, 2), payload);
		const parsed = parseFramedChunk(frame, { endOfStream: true });
		expect(parsed?.isFinal).toBe(false);
		expect(parsed?.ciphertext).toEqual(payload);
		expect(parsed?.bytesConsumed).toBe(7);
	});

	it("rejects an 8-byte varint declaring a value above quicvarint's MAX", () => {
		const frame = new Uint8Array([0xc0, 0, 0, 0, 0x80, 0, 0, 0]);
		expect(() => parseFramedChunk(frame, { endOfStream: true })).toThrow(/INVALID_MESSAGE/);
	});
});

describe("chunked bhttp framing errors", () => {
	it("reports malformed inner bhttp as InvalidMessage, like the buffered server", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const serverKeyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, {
			keyId: serverKeyConfig.keyId,
			kemId: serverKeyConfig.kemId,
			publicKey: serverKeyConfig.publicKey,
			symmetricAlgorithms: serverKeyConfig.symmetricAlgorithms,
		});
		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// Valid encapsulation, plaintext opening with framing indicator 4, which is
		// not one of the four bhttp defines. The decoder throws its own error there,
		// and it used to escape decapsulateRequest as a non-OHTTPError.
		const { encapsulatedRequest } = await client.encapsulate(new Uint8Array([0x04, 0x00]));

		await expect(
			server.decapsulateRequest(
				new Request("https://gateway.example.com/", {
					method: "POST",
					headers: { "Content-Type": MediaType.CHUNKED_REQUEST },
					body: new Uint8Array(encapsulatedRequest).buffer as ArrayBuffer,
				}),
			),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.InvalidMessage }));
	});
});

describe("chunked multi-suite key configs (RFC 9458 Appendix A)", () => {
	const aes128 = () =>
		new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
	const aes256 = () =>
		new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_256_GCM);

	it("follows the request header to the suite the client used", async () => {
		const keyConfig = await generateKeyConfig([aes128(), aes256()], 1);
		const server = new ChunkedOHTTPServer([keyConfig], {
			responseCrypto: { aead: [AEAD_AES_128_GCM, AEAD_AES_256_GCM] },
		});
		const published = parseKeyConfig(serializeKeyConfig(keyConfig));
		const request = new TextEncoder().encode("GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n");
		const response = new TextEncoder().encode("HTTP/1.1 200 OK\r\n\r\nHello");

		for (const suite of [aes128(), aes256()]) {
			const client = new ChunkedOHTTPClient(suite, published);
			const { encapsulatedRequest, context: bytesClient } = await client.encapsulate(request);
			const { request: decrypted, context: bytesGateway } =
				await server.decapsulate(encapsulatedRequest);

			expect(decrypted).toEqual(request);
			const encapsulatedResponse = await bytesGateway.encryptResponse(response);
			await expect(bytesClient.decryptResponse(encapsulatedResponse)).resolves.toEqual(response);
		}
	});

	it("rejects a header naming a pair the config does not advertise", async () => {
		// The AES-256 client's header reaches a gateway serving AES-128 only.
		const served = await generateKeyConfig(aes128(), 1);
		const wider = await generateKeyConfig([aes128(), aes256()], 1);
		const server = new ChunkedOHTTPServer([served]);
		const client = new ChunkedOHTTPClient(
			aes256(),
			parseKeyConfig(serializeKeyConfig({ ...wider, publicKey: served.publicKey })),
		);

		const { encapsulatedRequest } = await client.encapsulate(new Uint8Array([1]));
		await expect(server.decapsulate(encapsulatedRequest)).rejects.toThrow(
			/UNSUPPORTED_CIPHER_SUITE/,
		);
	});

	it("rejects a responseCrypto override that misses a served algorithm", async () => {
		const keyConfig = await generateKeyConfig([aes128(), aes256()], 1);

		expect(
			() => new ChunkedOHTTPServer([keyConfig], { responseCrypto: { aead: AEAD_AES_256_GCM } }),
		).toThrow(/UNSUPPORTED_CIPHER_SUITE/);
		expect(
			() =>
				new ChunkedOHTTPClient(aes128(), parseKeyConfig(serializeKeyConfig(keyConfig)), {
					responseCrypto: { aead: AEAD_AES_256_GCM },
				}),
		).toThrow(/UNSUPPORTED_CIPHER_SUITE/);
	});
});

describe("cancelling a peer that keeps sending", () => {
	const suite = () =>
		new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

	/** A body that keeps offering frames, slowly, until someone cancels it. */
	function chattyBody(parts: readonly Uint8Array[]) {
		let sent = 0;
		let cancelled = false;
		const body = new ReadableStream<Uint8Array>({
			async pull(controller) {
				const part = parts[sent];
				if (part === undefined) {
					// Never close: a body that drains would be cancelled too late to
					// observe, and the assertion would pass for the wrong reason.
					await new Promise(() => {});
					return;
				}
				// Slow enough that the reader is still mid-body when the gateway
				// gives up on it.
				await new Promise((resolve) => setTimeout(resolve, 2));
				sent += 1;
				controller.enqueue(part);
			},
			cancel() {
				cancelled = true;
			},
		});
		return {
			body,
			get sent() {
				return sent;
			},
			get cancelled() {
				return cancelled;
			},
		};
	}

	// Framing indicator 4, which bhttp does not define.
	const badBhttp = new Uint8Array([0x04, 0x00]);

	async function flush() {
		await new Promise((resolve) => setTimeout(resolve, 20));
	}

	it("cancels and unlocks a request rejected during header setup", async () => {
		const keyConfig = await generateKeyConfig(suite(), 1);
		const header = (await new ChunkedOHTTPClient(suite(), keyConfig).createRequestContext()).header;
		header[0] = 2;
		const source = chattyBody([header]);
		const request = new Request("https://gateway.example.com/", {
			method: "POST",
			headers: { "Content-Type": MediaType.CHUNKED_REQUEST },
			body: source.body,
			duplex: "half",
		} as RequestInit & { duplex: "half" });

		await expect(new ChunkedOHTTPServer([keyConfig]).decapsulateRequest(request)).rejects.toThrow(
			OHTTPErrorCode.UnknownKeyId,
		);

		expect(source.cancelled).toBe(true);
		expect(request.body?.locked).toBe(false);
	});

	it("cancels and unlocks a response when key derivation fails", async () => {
		const failure = new Error("KDF failed");
		const kdf = KDF_HKDF_SHA256();
		const keyConfig = await generateKeyConfig(suite(), 1);
		const client = new ChunkedOHTTPClient(suite(), keyConfig, {
			responseCrypto: {
				kdf: () =>
					new Proxy(kdf, {
						get: (target, property) =>
							property === "Extract"
								? async () => Promise.reject(failure)
								: Reflect.get(target, property),
					}),
			},
		});
		const { context } = await client.encapsulateRequest(new Request("https://target.example.com/"));
		const source = chattyBody([new Uint8Array(16)]);
		const response = new Response(source.body, {
			headers: { "Content-Type": MediaType.CHUNKED_RESPONSE },
		});

		await expect(context.decapsulateResponse(response)).rejects.toBe(failure);

		expect(source.cancelled).toBe(true);
		expect(response.body?.locked).toBe(false);
	});

	it("cancels the request body when the inner bhttp is malformed", async () => {
		const serverKeyConfig = await generateKeyConfig(suite(), 1);
		const client = new ChunkedOHTTPClient(
			suite(),
			parseKeyConfig(serializeKeyConfig(serverKeyConfig)),
		);
		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		const ctx = await client.createRequestContext();
		const parts = [ctx.header, frameChunk(await ctx.sealChunk(badBhttp), false)];
		for (let i = 0; i < 50; i++) {
			parts.push(frameChunk(await ctx.sealChunk(new Uint8Array([0x00])), false));
		}
		const source = chattyBody(parts);

		await expect(
			server.decapsulateRequest(
				new Request("https://gateway.example.com/", {
					method: "POST",
					headers: { "Content-Type": MediaType.CHUNKED_REQUEST },
					body: source.body,
					duplex: "half",
				} as RequestInit & { duplex: "half" }),
			),
		).rejects.toThrow(/INVALID_MESSAGE/);
		await flush();

		// Without the cancel the gateway just stops reading, leaving the peer to
		// hold a body nobody will ever take.
		expect(source.cancelled).toBe(true);
		expect(source.sent).toBeLessThan(parts.length);
	});

	it("cancels the response body when the inner bhttp is malformed", async () => {
		const serverKeyConfig = await generateKeyConfig(suite(), 1);
		const client = new ChunkedOHTTPClient(
			suite(),
			parseKeyConfig(serializeKeyConfig(serverKeyConfig)),
		);
		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		const { init, context } = await client.encapsulateRequest(
			new Request("https://target.example.com/", { method: "GET" }),
		);
		const encapsulatedRequest = new Uint8Array(
			await new Request("https://gateway.example.com/", init).arrayBuffer(),
		);
		const serverReq = await server.createRequestContext(
			encapsulatedRequest.subarray(0, parseRequestHeader(encapsulatedRequest).offset),
		);
		const responseCtx = await serverReq.createResponseContext();

		const parts = [
			responseCtx.responseNonce,
			frameChunk(await responseCtx.sealChunk(badBhttp), false),
		];
		for (let i = 0; i < 50; i++) {
			parts.push(frameChunk(await responseCtx.sealChunk(new Uint8Array([0x00])), false));
		}
		const source = chattyBody(parts);

		await expect(
			context.decapsulateResponse(
				new Response(source.body, { headers: { "Content-Type": MediaType.CHUNKED_RESPONSE } }),
			),
		).rejects.toThrow(/INVALID_MESSAGE/);
		await flush();

		expect(source.cancelled).toBe(true);
		expect(source.sent).toBeLessThan(parts.length);
	});

	it("stops reading the peer when the consumer cancels the body", async () => {
		const serverKeyConfig = await generateKeyConfig(suite(), 1);
		const client = new ChunkedOHTTPClient(
			suite(),
			parseKeyConfig(serializeKeyConfig(serverKeyConfig)),
		);
		const server = new ChunkedOHTTPServer([serverKeyConfig]);

		// One OHTTP frame per bhttp output, so the peer always has more to send.
		let n = 0;
		const bhttp = bhttpEncoder().encodeRequestStream(
			new Request("https://target.example.com/", {
				method: "POST",
				body: new ReadableStream<Uint8Array>({
					pull(controller) {
						if (n++ < 50) controller.enqueue(new Uint8Array([0x41]));
						else controller.close();
					},
				}),
				duplex: "half",
			} as RequestInit & { duplex: "half" }),
		);

		const ctx = await client.createRequestContext();
		const parts = [ctx.header];
		const bhttpReader = bhttp.getReader();
		for (;;) {
			const { done, value } = await bhttpReader.read();
			if (done) break;
			parts.push(frameChunk(await ctx.sealChunk(value), false));
		}
		const source = chattyBody(parts);

		const { request } = await server.decapsulateRequest(
			new Request("https://gateway.example.com/", {
				method: "POST",
				headers: { "Content-Type": MediaType.CHUNKED_REQUEST },
				body: source.body,
				duplex: "half",
			} as RequestInit & { duplex: "half" }),
		);

		// Read one chunk, then walk away.
		const reader = (request.body as ReadableStream<Uint8Array>).getReader();
		await reader.read();
		await reader.cancel(new Error("consumer went away"));
		await flush();

		// Cancellation crosses pipeThrough asynchronously, so a few in-flight pulls
		// may land after cancel(); what matters is that reading then stops.
		expect(source.cancelled).toBe(true);
		const sentAfterCancel = source.sent;
		await flush();
		expect(source.sent).toBe(sentAfterCancel);
		expect(source.sent).toBeLessThan(parts.length);
	});

	it("keeps the suites it validated when the caller changes theirs", async () => {
		const aes128 = suite();
		const aes256 = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_256_GCM);
		const keyConfig = await generateKeyConfig(aes128, 1);
		const server = new ChunkedOHTTPServer([keyConfig]);

		(keyConfig.suites as CipherSuite[]).push(aes256);
		const client = new ChunkedOHTTPClient(aes256, {
			...parseKeyConfig(serializeKeyConfig(keyConfig)),
			symmetricAlgorithms: [{ kdfId: KdfId.HKDF_SHA256, aeadId: AeadId.AES_256_GCM }],
		});
		const { encapsulatedRequest } = await client.encapsulate(new Uint8Array([1]));

		await expect(server.decapsulate(encapsulatedRequest)).rejects.toThrow(
			/UNSUPPORTED_CIPHER_SUITE/,
		);
	});
});

describe("chunked server request guards", () => {
	const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

	/** keyId + kemId + kdfId + aeadId + `encLength` zero bytes. */
	function header(keyId: number, kemId: number, encLength: number): Uint8Array {
		const bytes = new Uint8Array(7 + encLength);
		bytes[0] = keyId;
		bytes[1] = kemId >> 8;
		bytes[2] = kemId & 0xff;
		bytes[4] = KdfId.HKDF_SHA256;
		bytes[6] = AeadId.AES_128_GCM;
		return bytes;
	}

	async function serverWithKeyId1() {
		return new ChunkedOHTTPServer([await generateKeyConfig(suite, 1)]);
	}

	it("rejects a header naming an unknown key id", async () => {
		const server = await serverWithKeyId1();
		await expect(
			server.createRequestContext(header(9, KemId.X25519_HKDF_SHA256, 32)),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.UnknownKeyId }));
	});

	it("rejects a header naming a different KEM than the key config", async () => {
		const server = await serverWithKeyId1();
		await expect(
			server.createRequestContext(header(1, KemId.P256_HKDF_SHA256, 65)),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.UnsupportedCipherSuite }));
	});

	it("rejects a header truncated before the enc", async () => {
		const server = await serverWithKeyId1();
		await expect(
			server.createRequestContext(header(1, KemId.X25519_HKDF_SHA256, 31)),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.InvalidMessage }));
	});

	it("rejects a request without the chunked content type", async () => {
		const server = await serverWithKeyId1();
		const request = new Request("https://example.com", {
			method: "POST",
			headers: { "content-type": MediaType.REQUEST },
			body: header(1, KemId.X25519_HKDF_SHA256, 32),
		});
		await expect(server.decapsulateRequest(request)).rejects.toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.InvalidMessage }),
		);
	});

	// The reader loop fills to 7 bytes, then to 7 + Nenc; a stream that ends in
	// either window must not leave a half-parsed header behind.
	it.each([3, 20])("rejects a body that ends after %i header bytes", async (prefix) => {
		const server = await serverWithKeyId1();
		const bytes = header(1, KemId.X25519_HKDF_SHA256, 32).slice(0, prefix);
		const request = new Request("https://example.com", {
			method: "POST",
			headers: { "content-type": MediaType.CHUNKED_REQUEST },
			body: new ReadableStream<Uint8Array>({
				start(controller) {
					controller.enqueue(bytes);
					controller.close();
				},
			}),
			// @ts-expect-error duplex is required for a streaming body but missing from lib.dom
			duplex: "half",
		});
		await expect(server.decapsulateRequest(request)).rejects.toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.InvalidMessage }),
		);
	});
});

describe("chunked HTTP padding", () => {
	it("pads an empty GET to 1 KiB of BHTTP", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig]);
		const { init } = await client.encapsulateRequest(new Request("https://example.com/"));
		const bytes = new Uint8Array(await new Request("https://gateway.example/", init).arrayBuffer());
		const { offset } = parseRequestHeader(bytes);
		const frame = parseFramedChunk(bytes.subarray(offset), { endOfStream: true });
		expect(frame?.isFinal).toBe(false);
		expect(frame?.ciphertext.length).toBe(1024 + 16);
		const final = parseFramedChunk(bytes.subarray(offset + (frame?.bytesConsumed ?? 0)), {
			endOfStream: true,
		});
		expect(final?.isFinal).toBe(true);
		expect(final?.ciphertext.length).toBe(16);
		const decoded = await server.decapsulateRequest(
			new Request("https://gateway.example/", { ...init, body: bytes }),
		);
		expect(decoded.request.method).toBe("GET");
		expect(await decoded.request.text()).toBe("");
	});
	it("should preserve abort reasons that are BHTTP size-limit errors", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig]);
		const reason = new MessageLimitExceededError("caller cancelled");
		const signal = AbortSignal.abort(reason);
		const aborted = await client.encapsulateRequest(new Request("https://example.com/"), {
			signal,
		});
		await expect((aborted.init.body as ReadableStream<Uint8Array>).getReader().read()).rejects.toBe(
			reason,
		);

		const { init } = await client.encapsulateRequest(new Request("https://example.com/"));
		const { context } = await server.decapsulateRequest(
			new Request("https://gateway.example/", init),
		);
		const response = await context.encapsulateResponse(new Response("hello"), { signal });
		await expect((response.body as ReadableStream<Uint8Array>).getReader().read()).rejects.toBe(
			reason,
		);
	});

	it("should authenticate padding-only final frames before completing HTTP bodies", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig, { padding: 32768 });
		const server = new ChunkedOHTTPServer([keyConfig], { padding: 32768 });
		const { init, context } = await client.encapsulateRequest(
			new Request("https://example.com/", { method: "POST", body: "hello" }),
		);
		const bytes = await collectStream(init.body);
		const received = await server.decapsulateRequest(
			new Request("https://gateway.example/", { ...init, body: bytes }),
		);
		expect(await received.request.text()).toBe("hello");
		const response = await received.context.encapsulateResponse(new Response("hello"));
		const responseBytes = await collectStream(response.body as ReadableStream<Uint8Array>);

		// Last padding byte, before the empty final frame (marker + tag).
		bytes[bytes.length - 33] = (bytes[bytes.length - 33] as number) ^ 1;
		await expect(
			server
				.decapsulateRequest(new Request("https://gateway.example/", { ...init, body: bytes }))
				.then(({ request }) => collectStream(request.body as ReadableStream<Uint8Array>)),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.DecryptionFailed }));
		responseBytes[responseBytes.length - 33] =
			(responseBytes[responseBytes.length - 33] as number) ^ 1;
		await expect(
			context
				.decapsulateResponse(new Response(responseBytes, { headers: response.headers }))
				.then((response) => collectStream(response.body as ReadableStream<Uint8Array>)),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.DecryptionFailed }));
	});

	it.each([
		{},
		{ maxMessageSize: 65536 },
		{ padding: 0 },
		{ padding: 8192 },
		{ padding: (size: number) => Math.ceil(size / 4096) * 4096 },
	])("should pad both directions with options %j", async (options) => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig, options);
		const server = new ChunkedOHTTPServer([keyConfig], options);
		const body = "x".repeat(20000);
		const { init, context } = await client.encapsulateRequest(
			new Request("https://example.com/", { method: "POST", body }),
		);
		const request = new Uint8Array(
			await new Request("https://gateway.example/", init).arrayBuffer(),
		);
		const { offset } = parseRequestHeader(request);
		const finalSize =
			options.padding === 0
				? undefined
				: typeof options.padding === "function"
					? 4096
					: (options.padding ?? padme(20000) - 16384);
		checkPaddedFrames(request.subarray(offset), finalSize);
		const received = await server.decapsulateRequest(
			new Request("https://gateway.example/", { ...init, body: request }),
		);
		expect(await received.request.text()).toBe(body);
		const response = await received.context.encapsulateResponse(new Response(body));
		const responseBytes = new Uint8Array(await response.arrayBuffer());
		checkPaddedFrames(responseBytes.subarray(getResponseNonceLength(suite)), finalSize);
		const decoded = await context.decapsulateResponse(
			new Response(responseBytes, { headers: response.headers }),
		);
		expect(await decoded.text()).toBe(body);

		// Changing the last padding byte must still fail authentication.
		request[request.length - 33] = (request[request.length - 33] as number) ^ 1;
		await expect(server.decapsulate(request)).rejects.toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.DecryptionFailed }),
		);
	});

	it("should report MessageTooLarge for an oversized chunked HTTP request", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig], { maxMessageSize: 4096 });
		const { init } = await client.encapsulateRequest(
			new Request("https://example.com/", { method: "POST", body: "x".repeat(100_000) }),
		);
		await expect(
			server
				.decapsulateRequest(new Request("https://gateway.example/", init))
				.then(({ request }) => collectStream(request.body as ReadableStream<Uint8Array>)),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.MessageTooLarge }));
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
			expect(() => new ChunkedOHTTPClient(suite, keyConfig, options)).toThrow(RangeError);
			expect(() => new ChunkedOHTTPServer([keyConfig], options)).toThrow(RangeError);
		}
		expect(
			() => new ChunkedOHTTPClient(suite, keyConfig, { maxMessageSize: 1000, padding: 0 }),
		).not.toThrow();
		expect(
			() => new ChunkedOHTTPServer([keyConfig], { maxMessageSize: 1000, padding: 0 }),
		).not.toThrow();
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
			expect(() => new ChunkedOHTTPClient(suite, keyConfig, { padding })).toThrow(RangeError);
			expect(() => new ChunkedOHTTPServer([keyConfig], { padding })).toThrow(RangeError);
		},
	);
});

// Helpers

function checkPaddedFrames(bytes: Uint8Array<ArrayBuffer>, finalSize: number | undefined) {
	const sizes: number[] = [];
	for (let rest = bytes; rest.length > 0; ) {
		const frame = parseFramedChunk(rest, { endOfStream: true });
		if (!frame) throw new Error("Truncated frame");
		sizes.push(frame.ciphertext.length - 16);
		rest = rest.subarray(frame.bytesConsumed);
	}
	expect(sizes.at(-1)).toBe(0);
	if (finalSize !== undefined) expect(sizes).toEqual([16384, finalSize, 0]);
}

describe("chunked transport hints and client key snapshot", () => {
	const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);

	it("sets Incremental: ?1 on the relay request and the gateway response (draft-08 Section 4)", async () => {
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig]);

		const { init } = await client.encapsulateRequest(new Request("https://target.example/"));
		const outer = new Request("https://gateway.example/", init);
		expect(outer.headers.get("incremental")).toBe("?1");

		const { context } = await server.decapsulateRequest(outer);
		const response = await context.encapsulateResponse(new Response("ok"));
		expect(response.headers.get("incremental")).toBe("?1");
		await response.arrayBuffer();
	});

	it("keeps its own copy of the key config", async () => {
		const keyConfig = await generateKeyConfig(suite, 1);
		const published = { ...keyConfig, publicKey: keyConfig.publicKey.slice() };
		const client = new ChunkedOHTTPClient(suite, published);
		published.publicKey.fill(0);
		(published as { keyId: number }).keyId = 2;

		const { encapsulatedRequest } = await client.encapsulate(new Uint8Array([1]));
		const { request } = await new ChunkedOHTTPServer([keyConfig]).decapsulate(encapsulatedRequest);
		expect(request).toEqual(new Uint8Array([1]));
	});
});

describe("time to first byte", () => {
	it.each([
		{ padding: 0, written: 100, delivered: 100 },
		{ padding: undefined, written: 20_000, delivered: 16_000 }, // first full chunk
	])(
		"delivers $delivered of $written open-body bytes, padding $padding",
		async ({ padding, written, delivered }) => {
			const suite = new CipherSuite(
				KEM_DHKEM_X25519_HKDF_SHA256,
				KDF_HKDF_SHA256,
				AEAD_AES_128_GCM,
			);
			const keyConfig = await generateKeyConfig(suite, 1);
			const client = new ChunkedOHTTPClient(suite, keyConfig, { padding });
			const server = new ChunkedOHTTPServer([keyConfig], { padding });
			const { init, context } = await client.encapsulateRequest(
				new Request("https://example.com/"),
			);
			const { context: serverCtx } = await server.decapsulateRequest(
				new Request("https://relay.example/", { ...init, duplex: "half" } as RequestInit),
			);

			const body = new TransformStream<Uint8Array, Uint8Array>();
			void body.writable.getWriter().write(new Uint8Array(written)); // never closed
			const outer = await serverCtx.encapsulateResponse(new Response(body.readable));
			const reader = (await context.decapsulateResponse(outer)).body?.getReader();
			let got = 0;
			while (got < delivered) got += (await reader?.read())?.value?.length ?? 0;
		},
		2_000,
	);

	it("rejects non-200 outer chunked responses and unknown keyId on the first 7 bytes", async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);
		const client = new ChunkedOHTTPClient(suite, parseKeyConfig(serializeKeyConfig(keyConfig)));
		const server = new ChunkedOHTTPServer([keyConfig]);

		const { context } = await client.encapsulateRequest(new Request("https://example.com/"));
		const resCancel = vi.fn();
		await expect(
			context.decapsulateResponse(
				new Response(new ReadableStream({ cancel: resCancel }), {
					status: 400,
					headers: { "Content-Type": MediaType.CHUNKED_RESPONSE },
				}),
			),
		).rejects.toThrow(expect.objectContaining({ code: OHTTPErrorCode.InvalidMessage }));
		expect(resCancel).toHaveBeenCalled();

		const reqCancel = vi.fn();
		const req = new Request("https://gateway.example/", {
			method: "POST",
			headers: { "Content-Type": MediaType.CHUNKED_REQUEST },
			body: new ReadableStream<Uint8Array>({
				start(controller) {
					controller.enqueue(
						new Uint8Array([
							99,
							KemId.MLKEM1024_P384 >> 8,
							KemId.MLKEM1024_P384 & 0xff,
							0,
							KdfId.HKDF_SHA256,
							0,
							AeadId.AES_128_GCM,
						]),
					);
				},
				cancel: reqCancel,
			}),
			duplex: "half",
		} as RequestInit);
		await expect(server.decapsulateRequest(req)).rejects.toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.UnknownKeyId }),
		);
		expect(reqCancel).toHaveBeenCalled();
	});

	it("leaves streaming bodies untouched and clones usable when chunked crypto setup fails", {
		timeout: 1000,
	}, async () => {
		const suite = new CipherSuite(KEM_DHKEM_X25519_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM);
		const keyConfig = await generateKeyConfig(suite, 1);

		const reqCancel = vi.fn();
		const reqBody = new ReadableStream<Uint8Array>({
			start(controller) {
				controller.enqueue(new TextEncoder().encode("request fallback"));
				controller.close();
			},
			cancel: reqCancel,
		});
		const req = new Request("https://example.com/", {
			method: "POST",
			body: reqBody,
			duplex: "half",
		} as RequestInit);
		const reqFallback = req.clone();
		const failingClient = new ChunkedOHTTPClient(suite, keyConfig);
		vi.spyOn(suite, "SetupSender").mockRejectedValueOnce(new Error("boom"));
		await expect(failingClient.encapsulateRequest(req)).rejects.toThrow(
			expect.objectContaining({ code: OHTTPErrorCode.EncryptionFailed }),
		);
		expect(reqCancel).not.toHaveBeenCalled();
		expect(req.bodyUsed).toBe(false);
		expect(await req.text()).toBe("request fallback");
		expect(await reqFallback.text()).toBe("request fallback");

		const client = new ChunkedOHTTPClient(suite, keyConfig);
		const server = new ChunkedOHTTPServer([keyConfig], {
			responseCrypto: {
				kdf: () => ({
					...KDF_HKDF_SHA256(),
					Extract: () => Promise.reject(new Error("kdf boom")),
				}),
			},
		});
		const { init } = await client.encapsulateRequest(new Request("https://example.com/"));
		const { context } = await server.decapsulateRequest(
			new Request("https://gateway.example/", init),
		);
		const resCancel = vi.fn();
		const resBody = new ReadableStream<Uint8Array>({
			start(controller) {
				controller.enqueue(new TextEncoder().encode("response fallback"));
				controller.close();
			},
			cancel: resCancel,
		});
		const res = new Response(resBody);
		const resFallback = res.clone();
		await expect(context.encapsulateResponse(res)).rejects.toThrow("kdf boom");
		expect(resCancel).not.toHaveBeenCalled();
		expect(res.bodyUsed).toBe(false);
		expect(await res.text()).toBe("response fallback");
		expect(await resFallback.text()).toBe("response fallback");
	});
});
