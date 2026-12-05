/**
 * Streaming transforms for chunked OHTTP
 *
 * Provides TransformStream-based encryption/decryption for true streaming
 * of chunked OHTTP requests and responses.
 */

import type { AEAD as AeadImpl, RecipientContext, SenderContext } from "hpke";
import { decode as decodeVarint, encode as encodeVarint } from "quicvarint";
import {
	AEAD_TAG_SIZE,
	DEFAULT_MAX_CHUNK_SIZE,
	DEFAULT_MAX_CHUNKED_OHTTP_MESSAGE_SIZE,
	DEFAULT_MAX_FRAME_SIZE,
} from "./constants.ts";
import { FINAL_CHUNK_AAD, openResponseChunk, sealResponseChunk } from "./encapsulation.ts";
import { OHTTPError, OHTTPErrorCode } from "./errors.ts";
import { parseFramedChunk } from "./framing.ts";
import { asOwnedBytes, concat, createChunkBudget } from "./utils.ts";

/** Read exactly `length` bytes from `reader`, returning them and any zero-copy remainder. */
export async function readExact(
	reader: ReadableStreamDefaultReader<Uint8Array>,
	length: number,
	signal?: AbortSignal,
	prefix: Uint8Array = EMPTY,
): Promise<{ readonly bytes: Uint8Array; readonly remainder: Uint8Array }> {
	if (prefix.length >= length) {
		return { bytes: prefix.subarray(0, length), remainder: prefix.subarray(length) };
	}
	const bytes = new Uint8Array(length);
	bytes.set(prefix, 0);
	let filled = prefix.length;
	while (filled < length) {
		const { done, value } = await reader.read();
		if (done) {
			if (signal?.aborted) throw signal.reason;
			throw new OHTTPError(OHTTPErrorCode.InvalidMessage);
		}
		const take = Math.min(value.length, length - filled);
		bytes.set(value.subarray(0, take), filled);
		filled += take;
		if (filled === length) {
			return { bytes, remainder: value.subarray(take) };
		}
	}
	return { bytes, remainder: EMPTY };
}

/** Continue an existing reader, optionally emitting already-read bytes first. */
export function streamFromReader(
	reader: ReadableStreamDefaultReader<Uint8Array>,
	prefix: Uint8Array = EMPTY,
	signal?: AbortSignal,
	mapError: (error: unknown) => unknown = (error) => error,
): ReadableStream<Uint8Array> {
	let first = prefix;
	let released = false;
	let streamController: ReadableStreamDefaultController<Uint8Array> | undefined;
	function release() {
		if (released) return;
		released = true;
		signal?.removeEventListener("abort", abort);
		reader.releaseLock();
	}
	function abort() {
		streamController?.error(signal?.reason);
		void reader
			.cancel(signal?.reason)
			.catch(() => {})
			.finally(release);
	}

	return new ReadableStream<Uint8Array>({
		start(controller) {
			streamController = controller;
			if (signal?.aborted) abort();
			else signal?.addEventListener("abort", abort, { once: true });
		},

		async pull(controller) {
			if (signal?.aborted) return;
			if (first.length > 0) {
				controller.enqueue(first);
				first = EMPTY;
				return;
			}

			let done: boolean;
			let value: Uint8Array | undefined;
			try {
				({ done, value } = await reader.read());
			} catch (error) {
				if (signal?.aborted) {
					release();
					return;
				}
				try {
					await reader.cancel(error);
				} catch {}
				release();
				throw mapError(error);
			}
			if (signal?.aborted) {
				release();
				return;
			}
			if (!done && value !== undefined) {
				controller.enqueue(value);
				return;
			}
			release();
			controller.close();
		},

		async cancel(reason) {
			try {
				await reader.cancel(reason);
			} finally {
				release();
			}
		},
	});
}

/** Preserve demand and cancellation while translating errors from a peer codec. */
export function mapStreamErrors(
	stream: ReadableStream<Uint8Array>,
	mapError: (error: unknown) => unknown,
): ReadableStream<Uint8Array> {
	return streamFromReader(stream.getReader(), EMPTY, undefined, mapError);
}

const EMPTY = new Uint8Array(0);

/** Cancellation shared by one high-level streaming operation. */
export interface StreamOperationOptions {
	/** Abort the operation and cancel its input stream with the signal's reason. */
	readonly signal?: AbortSignal;
}

/**
 * How many per-chunk AEAD calls a streaming transform keeps in flight.
 *
 * Response chunk seals/opens are independent (counter-derived nonces, one fixed
 * key, no chaining), so a small window of them can run concurrently while
 * output order is preserved by draining a FIFO. On Node every `crypto.subtle`
 * call runs on the libuv threadpool (default size 4) and Chromium similarly
 * dispatches to a worker pool, so a window of 4 overlaps the per-call latency
 * that otherwise serializes the stream; on runtimes with synchronous-under-the-
 * hood crypto (workerd) it is harmless. Measured by bench:overlap (chunkedSeal
 * c=1 vs c=4).
 * The request leg gains nothing yet: hpke holds a per-context lock across each
 * Seal/Open, so its window queues inside hpke instead of overlapping.
 */
const AEAD_PIPELINE_DEPTH = 4;

/** AEAD result used to translate failures into OHTTP errors. */
type SettledChunk = { ok: true; value: Uint8Array } | { ok: false; error: unknown };

function settle(p: Promise<Uint8Array>): Promise<SettledChunk> {
	return p.then(
		(value) => ({ ok: true, value }),
		(error: unknown) => ({ ok: false, error }),
	);
}

/** Drain operations on readable demand, independently of subsequent input.
 * The writable high-water mark bounds crypto concurrency and read-ahead,
 * including during flush. */
function createCryptoPipeline() {
	const output = new TransformStream<Promise<Uint8Array[]>, Uint8Array>(
		{
			async transform(operation, controller) {
				for (const chunk of await operation) controller.enqueue(chunk);
			},
		},
		{ highWaterMark: AEAD_PIPELINE_DEPTH },
	);
	const writer = output.writable.getWriter();
	return {
		readable: output.readable,
		writable(sink: { write(chunk: Uint8Array): Promise<void>; close(): Promise<void> }) {
			return new WritableStream<Uint8Array>({
				start(controller) {
					void writer.closed.catch((error: unknown) => controller.error(error));
				},
				async write(chunk) {
					try {
						await sink.write(chunk);
					} catch (error) {
						await writer.abort(error);
						throw error;
					}
				},
				async close() {
					try {
						await sink.close();
						await writer.close();
					} catch (error) {
						await writer.abort(error);
						throw error;
					}
				},
				abort: (reason) => writer.abort(reason),
			});
		},
		enqueue(operation: Promise<Uint8Array[]>) {
			// Capture failures immediately, even if downstream has not pulled yet.
			void operation.catch(() => {});
			void writer.write(operation).catch(() => {});
			return writer.ready;
		},
	};
}

async function encryptedFrame(operation: Promise<Uint8Array>, isFinal: boolean) {
	const result = await settle(operation);
	if (!result.ok) throw new OHTTPError(OHTTPErrorCode.EncryptionFailed);
	return [encodeVarint(isFinal ? 0 : result.value.length), result.value];
}

async function decryptedFrame(operation: Promise<Uint8Array>) {
	const result = await settle(operation);
	if (!result.ok) {
		throw result.error instanceof OHTTPError
			? result.error
			: new OHTTPError(OHTTPErrorCode.DecryptionFailed);
	}
	return [result.value];
}

/**
 * Append-and-consume byte queue. Incoming chunks are held by reference, so
 * `append` is O(1) with no copy; bytes are copied only when a read spans a chunk
 * boundary, and a read contained in a single chunk returns a zero-copy subarray.
 * This keeps decoding O(n) even when the stream is delivered in many small reads
 * (the realistic TLS/TCP case) — the previous copy-the-remainder-per-append
 * approach was O(n·k) there.
 */
class StreamBuffer {
	readonly #chunks: Uint8Array[] = [];
	#head = 0; // index of the first unconsumed chunk; shift() per chunk is O(k)
	#headOff = 0; // bytes already consumed from chunks[head]
	#total = 0; // bytes currently available across all chunks

	get length(): number {
		return this.#total;
	}

	append(chunk: Uint8Array): void {
		if (chunk.length === 0) return;
		this.#chunks.push(chunk);
		this.#total += chunk.length;
	}

	/** First available byte without consuming (length must be >= 1). */
	firstByte(): number {
		return (this.#chunks[this.#head] as Uint8Array)[this.#headOff] as number;
	}

	/** First `n` bytes as a contiguous array (must be <= length), without consuming. */
	peek(n: number): Uint8Array {
		if (n === 0) return EMPTY;
		const first = this.#chunks[this.#head] as Uint8Array;
		return first.length - this.#headOff >= n
			? first.subarray(this.#headOff, this.#headOff + n) // zero copy: within one chunk
			: this.#collect(n);
	}

	/** First `n` bytes as a contiguous array (must be <= length), consuming them. */
	read(n: number): Uint8Array {
		const out = this.peek(n);
		this.skip(n);
		return out;
	}

	/** Drop the first `n` bytes (must be <= length). */
	skip(n: number): void {
		this.#total -= n;
		let rem = n;
		while (rem > 0) {
			const c = this.#chunks[this.#head] as Uint8Array;
			const avail = c.length - this.#headOff;
			if (rem < avail) {
				this.#headOff += rem;
				break;
			}
			rem -= avail;
			this.#chunks[this.#head] = EMPTY;
			this.#head++;
			this.#headOff = 0;
		}
		// Drop consumed chunks in bulk, keeping skip amortized O(1) per chunk
		if (this.#head === this.#chunks.length) {
			this.#chunks.length = 0;
			this.#head = 0;
		} else if (this.#head >= 64 && this.#head * 2 >= this.#chunks.length) {
			this.#chunks.splice(0, this.#head);
			this.#head = 0;
		}
	}

	#collect(n: number): Uint8Array {
		const out = new Uint8Array(n);
		let copied = 0;
		let off = this.#headOff;
		for (let i = this.#head; copied < n; i++) {
			const c = this.#chunks[i] as Uint8Array;
			const take = Math.min(c.length - off, n - copied);
			out.set(c.subarray(off, off + take), copied);
			copied += take;
			off = 0;
		}
		return out;
	}
}

// QUIC varint byte length from its first byte (1, 2, 4, or 8); mirrors quicvarint's read().
function varintLength(firstByte: number): number {
	return 1 << (firstByte >> 6);
}

/**
 * Create a TransformStream that encrypts plaintext chunks using HPKE sender context.
 *
 * Input: plaintext Uint8Array chunks (already chunked to maxChunkSize)
 * Output: framed ciphertext chunks (varint length + ciphertext)
 *
 * The transform handles:
 * - Sealing each chunk with HPKE (empty AAD for non-final, "final" for final)
 * - Framing with varint length prefix (0 for final chunk)
 *
 * Closing the writable emits the final chunk.
 */
export function createRequestEncryptTransform(
	senderContext: SenderContext,
	maxMessageSize: number = DEFAULT_MAX_CHUNKED_OHTTP_MESSAGE_SIZE,
): TransformStream<Uint8Array, Uint8Array> {
	const claim = createChunkBudget(maxMessageSize);
	const pipeline = createCryptoPipeline();
	const writable = pipeline.writable({
		async write(chunk) {
			// Seal on arrival; close sends an empty final chunk. hpke's context lock
			// is FIFO, so sequence numbers follow call order.
			if (chunk.length === 0) return;
			claim(chunk.length, false);
			await pipeline.enqueue(encryptedFrame(senderContext.Seal(chunk), false));
		},

		async close() {
			claim(0, true);
			await pipeline.enqueue(encryptedFrame(senderContext.Seal(EMPTY, FINAL_CHUNK_AAD), true));
		},
	});
	return { writable, readable: pipeline.readable };
}

/**
 * Decrypt length-prefixed ciphertext frames (draft-08), one per `openFrame`.
 *
 * The final chunk (length-0 marker) is delimited by end-of-stream, so it is
 * buffered and decrypted on close — decrypting earlier truncates it when it
 * arrives split across reads. `openFrame` owns any per-chunk state (e.g. a
 * counter) and may throw an {@link OHTTPError} to surface a specific code.
 */
function createFramedDecryptTransform(
	openFrame: (ciphertext: Uint8Array, isFinal: boolean) => Promise<Uint8Array>,
	maxMessageSize: number,
): TransformStream<Uint8Array, Uint8Array> {
	const claim = createChunkBudget(maxMessageSize);
	const buffer = new StreamBuffer();
	let inFinal = false;
	const pipeline = createCryptoPipeline();
	const writable = pipeline.writable({
		async write(chunk) {
			buffer.append(chunk);

			if (!inFinal) {
				for (;;) {
					if (buffer.length < 1) break;
					const vlen = varintLength(buffer.firstByte());
					if (buffer.length < vlen) break; // varint itself incomplete

					let length: number;
					try {
						length = decodeVarint(buffer.peek(vlen)).value;
					} catch {
						throw new OHTTPError(OHTTPErrorCode.InvalidMessage);
					}

					if (length === 0) {
						buffer.skip(vlen); // final marker; remaining bytes are the final chunk
						inFinal = true;
						break;
					}

					// `length` is the peer's claim: reject before buffering that much.
					if (length > DEFAULT_MAX_FRAME_SIZE) {
						throw new OHTTPError(OHTTPErrorCode.ChunkLimitExceeded);
					}

					const frameLen = vlen + length;
					if (buffer.length < frameLen) break; // frame incomplete, need more data

					// materialize exactly one frame (zero-copy when it sits in one read),
					// start its open immediately, and drain on downstream demand
					const frame = buffer.read(frameLen);
					const ciphertext = frame.subarray(vlen);
					if (ciphertext.length < AEAD_TAG_SIZE) {
						throw new OHTTPError(OHTTPErrorCode.DecryptionFailed);
					}
					claim(ciphertext.length - AEAD_TAG_SIZE, false);
					await pipeline.enqueue(decryptedFrame(openFrame(ciphertext, false)));
				}
			}

			// The final chunk is delimited by end-of-stream, so it has no declared
			// length to bound it. Checking here covers both the marker arriving in
			// the same read as its payload and a payload spread over many reads.
			if (inFinal && buffer.length > DEFAULT_MAX_FRAME_SIZE) {
				throw new OHTTPError(OHTTPErrorCode.ChunkLimitExceeded);
			}
		},

		async close() {
			// The stream is only complete once a final (0-length prefix) chunk arrives;
			// ending without one is a truncated message (draft-08 Section 7.3).
			if (!inFinal) {
				throw new OHTTPError(OHTTPErrorCode.InvalidMessage);
			}
			const ciphertext = buffer.read(buffer.length);
			if (ciphertext.length < AEAD_TAG_SIZE) {
				throw new OHTTPError(OHTTPErrorCode.DecryptionFailed);
			}
			claim(ciphertext.length - AEAD_TAG_SIZE, true);
			await pipeline.enqueue(decryptedFrame(openFrame(ciphertext, true)));
		},
	});
	return { writable, readable: pipeline.readable };
}

/**
 * Create a TransformStream that decrypts framed request chunks using an HPKE
 * recipient context (the context owns its own sequence numbering).
 */
export function createRequestDecryptTransform(
	recipientContext: RecipientContext,
	maxMessageSize: number = DEFAULT_MAX_CHUNKED_OHTTP_MESSAGE_SIZE,
): TransformStream<Uint8Array, Uint8Array> {
	return createFramedDecryptTransform(
		(ciphertext, isFinal) =>
			recipientContext.Open(ciphertext, isFinal ? FINAL_CHUNK_AAD : undefined),
		maxMessageSize,
	);
}

/**
 * Create a TransformStream that encrypts plaintext chunks for response.
 *
 * Input: plaintext Uint8Array chunks (already chunked to maxChunkSize)
 * Output: framed ciphertext chunks (varint length + ciphertext)
 *
 * Uses AEAD with counter-based nonces per draft-08 Section 6.2.
 */
export function createResponseEncryptTransform(
	aead: AeadImpl,
	aeadKey: Uint8Array,
	baseNonce: Uint8Array,
	maxMessageSize: number = DEFAULT_MAX_CHUNKED_OHTTP_MESSAGE_SIZE,
): TransformStream<Uint8Array, Uint8Array> {
	const claim = createChunkBudget(maxMessageSize);
	let counter = 0;
	const pipeline = createCryptoPipeline();
	const writable = pipeline.writable({
		async write(chunk) {
			if (chunk.length === 0) return;
			claim(chunk.length, false);
			await pipeline.enqueue(
				encryptedFrame(sealResponseChunk(aead, aeadKey, baseNonce, counter++, chunk, false), false),
			);
		},

		async close() {
			claim(0, true);
			await pipeline.enqueue(
				encryptedFrame(sealResponseChunk(aead, aeadKey, baseNonce, counter, EMPTY, true), true),
			);
		},
	});
	return { writable, readable: pipeline.readable };
}

/**
 * Create a TransformStream that decrypts framed response ciphertext.
 *
 * Input: framed ciphertext (may be partial/streaming)
 * Output: decrypted plaintext Uint8Array chunks
 *
 * Uses AEAD with counter-based nonces per draft-08 Section 6.2.
 */
export function createResponseDecryptTransform(
	aead: AeadImpl,
	aeadKey: Uint8Array,
	baseNonce: Uint8Array,
	maxMessageSize: number = DEFAULT_MAX_CHUNKED_OHTTP_MESSAGE_SIZE,
): TransformStream<Uint8Array, Uint8Array> {
	let counter = 0;
	// The counter is claimed synchronously at call time: opens are pipelined, so
	// the next frame's open may start before this one's promise resolves.
	return createFramedDecryptTransform((ciphertext, isFinal) => {
		return openResponseChunk(aead, aeadKey, baseNonce, counter++, ciphertext, isFinal);
	}, maxMessageSize);
}

export async function openFramedBytes(
	data: Uint8Array,
	openFrame: (ciphertext: Uint8Array, isFinal: boolean, counter: number) => Promise<Uint8Array>,
	maxMessageSize: number,
	parallel: boolean,
): Promise<Uint8Array<ArrayBuffer>> {
	const claim = createChunkBudget(maxMessageSize);
	const frames: Array<{ readonly ciphertext: Uint8Array; readonly isFinal: boolean }> = [];
	let offset = 0;
	let finished = false;
	while (!finished) {
		const parsed = parseFramedChunk(data.subarray(offset), { endOfStream: true });
		if (parsed === undefined) throw new OHTTPError(OHTTPErrorCode.InvalidMessage);
		if (parsed.ciphertext.length < AEAD_TAG_SIZE) {
			throw new OHTTPError(OHTTPErrorCode.DecryptionFailed);
		}
		claim(parsed.ciphertext.length - AEAD_TAG_SIZE, parsed.isFinal);
		frames.push({ ciphertext: parsed.ciphertext, isFinal: parsed.isFinal });
		offset += parsed.bytesConsumed;
		finished = parsed.isFinal;
	}
	if (frames.length === 1) {
		const only = frames[0] as { readonly ciphertext: Uint8Array; readonly isFinal: boolean };
		return asOwnedBytes(await openFrame(only.ciphertext, only.isFinal, 0));
	}
	const parts: Uint8Array[] = [];
	if (!parallel) {
		for (let i = 0; i < frames.length; i++) {
			const frame = frames[i] as { readonly ciphertext: Uint8Array; readonly isFinal: boolean };
			parts.push(await openFrame(frame.ciphertext, frame.isFinal, i));
		}
		return concat(parts);
	}
	for (let i = 0; i < frames.length; i += AEAD_PIPELINE_DEPTH) {
		const end = Math.min(i + AEAD_PIPELINE_DEPTH, frames.length);
		const pending: Promise<Uint8Array>[] = [];
		for (let j = i; j < end; j++) {
			const frame = frames[j] as { readonly ciphertext: Uint8Array; readonly isFinal: boolean };
			pending.push(openFrame(frame.ciphertext, frame.isFinal, j));
		}
		parts.push(...(await Promise.all(pending)));
	}
	return concat(parts);
}

export async function sealFramedResponseBytes(
	response: Uint8Array,
	responseNonce: Uint8Array,
	aead: AeadImpl,
	aeadKey: Uint8Array,
	aeadNonce: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
	const parts: Uint8Array[] = [responseNonce];
	if (response.length === 0) {
		const ct = await sealResponseChunk(aead, aeadKey, aeadNonce, 0, response, true);
		parts.push(encodeVarint(0), ct);
		return concat(parts);
	}
	const count = Math.ceil(response.length / DEFAULT_MAX_CHUNK_SIZE);
	for (let i = 0; i < count; i += AEAD_PIPELINE_DEPTH) {
		const endBatch = Math.min(i + AEAD_PIPELINE_DEPTH, count);
		const pending: Promise<Uint8Array<ArrayBuffer>>[] = [];
		for (let j = i; j < endBatch; j++) {
			const start = j * DEFAULT_MAX_CHUNK_SIZE;
			const end = Math.min(start + DEFAULT_MAX_CHUNK_SIZE, response.length);
			pending.push(
				sealResponseChunk(
					aead,
					aeadKey,
					aeadNonce,
					j,
					response.subarray(start, end),
					j === count - 1,
				),
			);
		}
		const sealed = await Promise.all(pending);
		for (let j = 0; j < sealed.length; j++) {
			const ct = sealed[j] as Uint8Array<ArrayBuffer>;
			const isFinal = i + j === count - 1;
			parts.push(encodeVarint(isFinal ? 0 : ct.length), ct);
		}
	}
	return concat(parts);
}

/**
 * Split input into chunks of at most maxChunkSize bytes, emitted per write.
 * `fixedSize` coalesces writes into full chunks so frame sizes hide write
 * sizes (for padding), holding back a partial chunk until close.
 */
export function createChunkerTransform(
	maxChunkSize: number,
	fixedSize = false,
): TransformStream<Uint8Array, Uint8Array> {
	if (!fixedSize) {
		return new TransformStream<Uint8Array, Uint8Array>({
			transform(chunk, controller) {
				for (let i = 0; i < chunk.length; i += maxChunkSize) {
					controller.enqueue(chunk.subarray(i, i + maxChunkSize));
				}
			},
		});
	}
	const buffer = new StreamBuffer();

	return new TransformStream<Uint8Array, Uint8Array>({
		transform(chunk, controller) {
			buffer.append(chunk);

			// emit views; input chunks are never mutated in place, so a downstream
			// consumer may safely hold one across its own async work
			while (buffer.length >= maxChunkSize) {
				controller.enqueue(buffer.read(maxChunkSize));
			}
		},

		flush(controller) {
			if (buffer.length > 0) {
				controller.enqueue(buffer.read(buffer.length));
			}
		},
	});
}
