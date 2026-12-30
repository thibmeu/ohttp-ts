// OHTTP-TS: Oblivious HTTP implementation
// RFC 9458: https://www.rfc-editor.org/rfc/rfc9458.txt
// Chunked OHTTP: https://datatracker.ietf.org/doc/html/draft-ietf-ohai-chunked-ohttp-08
// Incremental: https://www.rfc-editor.org/rfc/rfc10036.txt

// ============================================================================
// Errors
// ============================================================================

export { isOHTTPError, OHTTPError, OHTTPErrorCode } from "./errors.ts";

// ============================================================================
// Padding
// ============================================================================

export { type Padding, padme, padmeWithFloor } from "bhttp-ts";

// ============================================================================
// Client & Server classes
// ============================================================================

export {
	type ChunkedHttpClientContext,
	ChunkedOHTTPClient,
	type ChunkedOHTTPClientOptions,
	type ChunkedRequestContext,
	type ChunkedResponseContext,
	type ClientContext,
	type EncapsulatedChunkedRequest,
	type EncapsulatedChunkedRequestInit,
	type EncapsulatedRequest,
	type EncapsulatedRequestInit,
	type HttpClientContext,
	OHTTPClient,
	type OHTTPClientOptions,
	type StreamingRequestInit,
} from "./client.ts";

export {
	type ChunkedHttpServerContext,
	ChunkedOHTTPServer,
	type ChunkedOHTTPServerOptions,
	type ChunkedServerRequestContext,
	type ChunkedServerResponseContext,
	type DecapsulatedChunkedHttpRequest,
	type DecapsulatedHttpRequest,
	type DecapsulatedRequest,
	type HttpServerContext,
	OHTTPServer,
	type OHTTPServerOptions,
	type ServerContext,
} from "./server.ts";

// ============================================================================
// Algorithm IDs (like hpke factory constants)
// ============================================================================

export {
	AeadId,
	isValidAeadId,
	isValidKdfId,
	isValidKemId,
	KdfId,
	KemId,
} from "./keyConfig.ts";

// ============================================================================
// KeyConfig namespace
// ============================================================================

import {
	deriveKeyConfig,
	generateKeyConfig,
	getPublicKeyLength,
	importKeyConfig,
	type KeyConfig as KeyConfigType,
	type KeyConfigWithPrivate as KeyConfigWithPrivateType,
	keyConfigFromKeyPair,
	parseKeyConfig,
	parseKeyConfigs,
	type SymmetricAlgorithm as SymmetricAlgorithmType,
	selectKeyConfig,
	serializeKeyConfig,
	serializeKeyConfigs,
} from "./keyConfig.ts";

/** KeyConfig utilities for parsing, serializing, and generating OHTTP key configurations */
export const KeyConfig = {
	/** Generate a new KeyConfig with random key pair */
	generate: generateKeyConfig,
	/** Derive a deterministic KeyConfig from a seed (for testing; the seed is the private key) */
	derive: deriveKeyConfig,
	/** Import a KeyConfig from raw key bytes */
	import: importKeyConfig,
	/** Create a KeyConfig from an existing key pair, e.g. non-extractable CryptoKeys */
	fromKeyPair: keyConfigFromKeyPair,
	/** Parse a single KeyConfig from bytes */
	parse: parseKeyConfig,
	/** Parse multiple KeyConfigs from application/ohttp-keys format */
	parseMultiple: parseKeyConfigs,
	/** Pick the first config a suite can use, or the first usable suite from a list */
	select: selectKeyConfig,
	/** Serialize a KeyConfig to bytes */
	serialize: serializeKeyConfig,
	/** Serialize multiple KeyConfigs to application/ohttp-keys format */
	serializeMultiple: serializeKeyConfigs,
	/** Get the public key length for a KEM */
	getPublicKeyLength,
} as const;

// Re-export types
export type KeyConfig = KeyConfigType;
export type KeyConfigWithPrivate = KeyConfigWithPrivateType;
export type SymmetricAlgorithm = SymmetricAlgorithmType;

// ============================================================================
// Media Types (RFC 9458 Section 9, draft-ietf-ohai-chunked-ohttp-08 Section 8)
// ============================================================================

export { MediaType } from "./constants.ts";
export type { StreamOperationOptions } from "./streaming.ts";

// ============================================================================
// Labels namespace
// ============================================================================

import {
	AEAD_TAG_SIZE,
	CHUNKED_REQUEST_LABEL,
	CHUNKED_RESPONSE_LABEL,
	DEFAULT_MAX_CHUNK_SIZE,
	DEFAULT_MAX_CHUNKED_OHTTP_MESSAGE_SIZE,
	DEFAULT_MAX_FRAME_SIZE,
	DEFAULT_REQUEST_LABEL,
	DEFAULT_RESPONSE_LABEL,
} from "./constants.ts";

/** Protocol labels for OHTTP request/response encryption */
export const Labels = {
	/** Default label for standard OHTTP requests (RFC 9458) */
	REQUEST: DEFAULT_REQUEST_LABEL,
	/** Default label for standard OHTTP responses (RFC 9458) */
	RESPONSE: DEFAULT_RESPONSE_LABEL,
	/** Label for chunked OHTTP requests (draft-08) */
	CHUNKED_REQUEST: CHUNKED_REQUEST_LABEL,
	/** Label for chunked OHTTP responses (draft-08) */
	CHUNKED_RESPONSE: CHUNKED_RESPONSE_LABEL,
} as const;

/** Chunked OHTTP size limits */
export const Limits = {
	/** Plaintext bytes per chunk sent (16384) */
	MAX_CHUNK_SIZE: DEFAULT_MAX_CHUNK_SIZE,
	/** Largest ciphertext frame accepted (16384-byte chunk plus tag) */
	MAX_FRAME_SIZE: DEFAULT_MAX_FRAME_SIZE,
	/** AEAD tag bytes on every ciphertext chunk (16) */
	AEAD_TAG_SIZE,
	/** Default `maxMessageSize` for the chunked client and server (1 GiB) */
	DEFAULT_MAX_CHUNKED_MESSAGE_SIZE: DEFAULT_MAX_CHUNKED_OHTTP_MESSAGE_SIZE,
} as const;

// ============================================================================
// Incremental namespace
// ============================================================================

import {
	createIncrementalHeaders,
	getIncremental,
	INCREMENTAL_HEADER,
	parseIncremental,
	serializeIncremental,
	setIncremental,
} from "./incremental.ts";

/** Incremental HTTP header utilities (RFC 10036) */
export const Incremental = {
	/** Header name: "Incremental" */
	HEADER: INCREMENTAL_HEADER,
	/** Parse Incremental header value to boolean */
	parse: parseIncremental,
	/** Serialize boolean to Incremental header value */
	serialize: serializeIncremental,
	/** Get Incremental value from Headers object */
	get: getIncremental,
	/** Set Incremental value on Headers object */
	set: setIncremental,
	/** Create new Headers with Incremental header set */
	createHeaders: createIncrementalHeaders,
} as const;

// ============================================================================
// Low-level encapsulation (for advanced use)
// ============================================================================

export type { ResponseCrypto } from "./encapsulation.ts";
export { frameChunk, type ParsedChunk, parseFramedChunk } from "./framing.ts";
