# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The context from `ChunkedOHTTPClient.encapsulate` also has `decapsulateResponse`,
  so a request built from Binary HTTP bytes can stream its response.

## [1.0.0] - 2026-12-18

### Changed

- The Fetch APIs now use bhttp-ts 1.0.0. Both clients reject an invalid inner
  Host header or one that disagrees with the URL authority with `InvalidMessage`
  before reading the body.
- Updated the property tests to fast-check 5 and refreshed development dependencies.
- Both buffered and chunked `decapsulateRequest` now require an outer `POST`.
  Request-like objects with a missing or different `method` fail with `InvalidMessage`.
- Buffered `encapsulateRequest` and `decapsulateRequest` now reject inner requests
  containing `Expect: 100-continue` with `InvalidMessage`.

### Fixed

- The gateway example encrypts errors detected after successful decryption.
- Ignore empty stream chunks to avoid unnecessary memory growth when buffering bodies.

## [0.7.3] - 2026-12-06

### Changed

- Faster response crypto and buffered chunked OHTTP.
- bhttp-ts 0.7.2 rejects field values with leading or trailing whitespace. A
  peer on 0.7.2 or earlier that sends a repeated header with an empty last
  value now fails with `InvalidMessage`.

### Fixed

- The RFC 9458 Appendix A request and response plaintexts, which omit the empty
  header section, now decode. Requires bhttp-ts 0.7.2.
- The README gateway example checks the whole origin and no longer follows redirects.

## [0.7.2] - 2026-11-26

### Fixed

- Encoding now enforces the 64 KiB Binary HTTP metadata limit, so a gateway can
  no longer send a response its client rejects. Exceeding it reports
  `MessageTooLarge`, not `InvalidMessage`. Requires bhttp-ts 0.7.1.

## [0.7.1] - 2026-11-23

### Fixed

- Streaming no longer stalls on small writes: chunks are sealed as they arrive
  and closed with an empty final chunk. With padding on, frames stay 16 KiB.

### Security

- bhttp-ts 0.7.0: stricter BHTTP decoding. Invalid field names or values,
  content on GET/HEAD/204/205/304, a Host that does not match the authority,
  and non-streaming headers over 64 KiB now fail with `InvalidMessage`.
- quicvarint 0.2.2: stricter input checks.

## [0.7.0] - 2026-11-15

### Breaking changes

- Chunked `encapsulate`/`decapsulate` return `{ ..., context }` like the
  non-chunked classes; use `context.decryptResponse` / `context.encryptResponse`.
  `decapsulateResponse` and `encapsulateResponse` are removed.
- `parseFramedChunk(data, { endOfStream })` replaces `maxFrameSize`. A final
  chunk is returned only at end of stream; a frame cut short there throws
  `InvalidMessage`.
- Size constants moved from `Labels` to `Limits` (`MAX_CHUNK_SIZE`,
  `MAX_FRAME_SIZE`, `DEFAULT_MAX_CHUNKED_MESSAGE_SIZE`).
- `ChunkedServerRequestContext.keyConfig` is now `keyId`.
- `AEAD_TAG_SIZE` moved to `Limits.AEAD_TAG_SIZE`; `Labels.FINAL_CHUNK_AAD` is
  removed.
- Client constructors throw `InvalidKeyConfig` for a `keyId` outside 0-255.
- A response chunk that fails to open ends its `ChunkedResponseContext`; later
  opens throw `ChunkSequenceError`.
- `ChunkedRequestContext.createResponseContext` throws `InvalidMessage` for a
  response nonce of the wrong length.
- Removed `KeyConfig.selectSuite` and the `ClientEncapsulationContext`,
  `ServerEncapsulationContext` and `EncapsulatedRequestHeader` types.
- `KeyConfig.import` rejects a private key that does not match the public key.
- Chunked requests and responses send `Incremental: ?1`
  (draft-ietf-ohai-chunked-ohttp-08); browser clients need a relay that allows
  it in `Access-Control-Allow-Headers`.
- The relay `RequestInit` sets `redirect: "manual"`, so a relay redirect is returned
  instead of resending the request to another origin (including in Workers).
- Low-level chunk opens throw `DecryptionFailed`, not `ChunkLimitExceeded`, for
  a ciphertext shorter than the AEAD tag, matching the streaming transforms.
- `frameChunk(ciphertext, false)` throws `ChunkLimitExceeded` for an empty
  ciphertext instead of emitting a zero length that marks the chunk final.
- `KeyConfig.import` and `KeyConfig.fromKeyPair` throw `InvalidKeyConfig` for
  keys hpke cannot deserialize or use, instead of hpke's own error.

### Added

- `KeyConfig.fromKeyPair(suites, keyId, keyPair)`, e.g. for non-extractable
  `CryptoKey`s.
- `ChunkedServerRequestContext.bytesConsumed`, the request header length.
- `KeyConfig.select([suiteA, suiteB], configs)` returns `{ suite, config }` for
  the first suite, in client order, that a config supports.

### Fixed

- Concurrent response chunk opens reject after an earlier authentication failure,
  while AEAD operations still run in parallel.
- Servers and `KeyConfig.fromKeyPair` copy the key-pair container.
- Chunked contexts no longer expose AEAD keys, nonces or HPKE contexts as
  symbol-keyed properties.
- Clients copy the key config they are given.
- Reusing a Node `Buffer` after parsing no longer changes retained keys
  or breaks response encryption.
- Queued request opens reject after an authentication failure.
- Aborting chunked setup handles errors from stream cancellation.
- Buffered chunked encryption rejects oversized input before crypto work.
- Response contexts no longer keep the decrypted request (server) or the
  encapsulated request (client) alive.
- A request or response rejected for its `Content-Type` has its body cancelled.

## [0.6.3] - 2026-11-13

### Fixed

- `ChunkedOHTTPServer.encapsulateResponse` rejects a response context that was
  already used, instead of encrypting again with the same AES-GCM key and nonce.
  It throws `ChunkSequenceError`.

### Changed

- Updated development and test dependencies, including HPKE 1.1.8.

- The `init` returned by `encapsulateRequest` now carries the request's
  `signal`, so aborting it cancels the relay fetch. It also sets
  `credentials: "omit"` and `referrerPolicy: "no-referrer"`. Override them on
  `init` if your relay needs cookies.

## [0.6.2] - 2026-10-28

### Fixed

- `parseFramedChunk` returns `undefined` when a varint length prefix is split
  across reads, instead of throwing `InvalidMessage`.
- Chunked HTTP helpers keep `MessageTooLarge`, `DecryptionFailed` and
  `ChunkLimitExceeded` instead of reporting every failure as `InvalidMessage`.
  Callers matching only `InvalidMessage` should handle these codes too.
- Chunked decoding no longer slows quadratically when a frame arrives in many
  small reads.

## [0.6.1] - 2026-09-30

### Breaking changes

- Normal and chunked HTTP helpers now default to `max(1024, padme(size))` padding.
  Constructors reject padding whose minimum exceeds `maxMessageSize`.

### Added

- Custom function padding policies and exported `padme` and `padmeWithFloor` helpers.

## [0.6.0] - 2026-09-16

### Fixed

- Fixed delays in chunked requests and responses when the sender pauses between chunks.

### Breaking changes

- HTTP helpers now pad outgoing requests and responses to 1 KiB multiples, or
  16 KiB for chunked OHTTP. This increases wire sizes. `maxMessageSize` includes
  padding on send and receive; limits below these defaults reject padded messages.
  Set `padding: 0` on the sender to disable padding, or choose a smaller multiple.

- The package now publishes ESM only.
- `hpke` is now a peer dependency. Package managers that do not install peers automatically require `hpke` 1.x to be installed alongside `ohttp-ts`.

### Security

- Chunked request and response streams are cancelled and unlocked when header or nonce setup fails before reader handoff.
- Manual server request contexts claim final chunks synchronously and become unusable after authentication failure, preventing concurrent calls from passing the final-chunk state check.
- Buffered byte APIs reject oversized request and response ciphertexts before HPKE setup, key derivation, or AEAD authentication.

## [0.5.2] - 2026-08-26

### Breaking changes

- Normal OHTTP messages default to a 1 MiB size limit.

### Changed

- Updated to `bhttp-ts` 0.5.4.
- Development scripts now use Node.js's native TypeScript support, removing the `tsx` dependency.
- Internal class state now uses native private fields.
- Incremental header references now use RFC 10036.
- Gateway examples validate client-provided URLs before fetching them.

## [0.5.1] - 2026-08-22

### Performance

- Updated to `bhttp-ts` 0.5.3 so chunked Fetch APIs preserve backpressure and cancellation end to end, keeping plaintext read-ahead bounded when the network consumer stalls without changing the public API.

## [0.5.0] - 2026-08-22

### Breaking changes

- `KeyConfigWithPrivate.suite` is now `suites`. A gateway can serve several `(KDF, AEAD)` pairs under one key identifier, as shown in RFC 9458 Appendix A. `KeyConfig.selectSuite` selects the suite named by each request.
- `generateKeyConfig`, `deriveKeyConfig`, and `importKeyConfig` no longer accept `symmetricAlgorithms`; they derive the wire-format list from their suites.
- Generated private keys are non-extractable by default. Only `generateKeyConfig` has an `extractable` option. Derived and imported keys are always non-extractable because the caller already has their source material.
- Chunked endpoints no longer expose `maxChunkSize` or `maxFrameSize`. They use the draft's 16 KiB chunk size and accept one resource setting, `maxMessageSize`, which defaults to 1 GiB.
- Malformed inner Binary HTTP now reports `InvalidMessage` on every API path, rather than `DecryptionFailed` on buffered paths or a bhttp-ts error on streaming paths.
- `parseFramedChunk` returns a view into its input instead of copying the ciphertext. Its input is typed `Uint8Array<ArrayBuffer>` and must not be mutated while the view is in use.
- Gateways keep their own copy of each key configuration. Mutating a config or its suite list after server construction no longer changes the server, and a config returned from decapsulation is not object-identical to the input.

### Added

- `responseCrypto.kdf` and `responseCrypto.aead` accept one factory or a list of factories, so a multi-suite gateway can provide each algorithm it serves. Clients and servers validate coverage at construction time.
- High-level chunked streaming operations accept an `AbortSignal`.

### Security

- Chunked requests and responses enforce the 16 KiB plaintext bound, its derived ciphertext bound, at most 2^32 chunks, and `maxMessageSize`. The same accounting applies to buffered streams and manual chunk contexts.
- Updated to `bhttp-ts` 0.5.2. Its streaming decoder limits Binary HTTP metadata to 64 KiB by default and rejects oversized declared fields before buffering their payload.
- Chunk counters are claimed before asynchronous AEAD work, preventing concurrent calls from reusing an `(AEAD key, nonce)` pair or shifting later counters.
- Servers reject empty key lists, duplicate or out-of-range key identifiers, suites incompatible with their public key, and configs whose algorithms they cannot serve. Key config constructors reject non-integer identifiers.
- Key config serialization checks public-key length, supported algorithms, and every 8-bit and 16-bit wire length instead of allowing integer truncation.
- Malformed Binary HTTP cancels the peer body. Consumer cancellation and operation aborts propagate their original reason, including aborts after the request header or response nonce has been parsed. WebCrypto calls already in flight are observed until they settle because WebCrypto cannot abort them.

### Performance

- Clients import the gateway public key once and retry only if that import fails. This removes an unchanged WebCrypto `importKey` from every request and improves 1 KiB encapsulation by about 6%.
- Complete chunked output is collected into one allocation. Framing and parsing use views where ownership permits, avoiding copies on the byte path.

### Testing and documentation

- The suite combines RFC 9458, chunked OHTTP draft, and `ohttp-js` interoperability vectors with fast-check properties for framing, round trips, fragmentation, ordering, malformed input, and concurrency. CI covers Node.js, browsers, Cloudflare Workers, and Bun examples.
- The README now has complete client and gateway examples, resource-limit and cancellation guidance, multi-suite configuration, gateway error handling, and the project's testing and security posture.

## [0.4.2] - 2026-08-20

### Added

- `StreamingRequestInit`, the `RequestInit & { duplex: "half" }` that a streaming request body requires. The DOM lib types still lack `duplex`, so building that `Request` needed a `@ts-expect-error`; annotating the init with this type does not.
- `KeyConfig.select` (`selectKeyConfig`), which picks the first config a `CipherSuite` can actually use. `parseKeyConfigs` reports what the gateway published; selection decides what this client can do with it. Reaching for `configs[0]` hands you whatever the gateway listed first, which may name a KEM your suite does not implement.
- The RFC 9458 and draft-08 Appendix A vectors are now known-answer tests: both specs' encapsulated requests are decapsulated, and both responses reproduced byte for byte from the spec's response nonce. Six transcribed values were wrong and nothing noticed, because the old assertions checked the vector file against itself. Round-trip tests cannot see a key-schedule error, since both sides derive the same wrong key and agree; corrupting the response HKDF `nonce` label now fails these two tests and nothing else.

### Fixed

- Bytes from the low-level API are typed `Uint8Array<ArrayBuffer>`, not a bare `Uint8Array`. Since TypeScript 5.7 the bare form means `ArrayBufferLike`, which the DOM `BodyInit` rejects, so `new Response(encapsulatedRequest)` failed with an error naming `URLSearchParams` in browsers and Workers. Node's `BodyInit` accepts it, so it never showed there, and the `Request`/`Response` API never exposed it. `test/types.assert.ts` pins the assignability under DOM lib.
  This also retires the internal `toArrayBuffer`, dropping a full copy of the request on the client and of the response payload on the gateway.
- Both clients accepted a key config whose KEM their `CipherSuite` does not implement, checking only the KDF and AEAD. With ML-KEM-768 that surfaced as an hpke `DeserializeError` from `encapsulate` rather than an `OHTTPError` from the constructor, and where two KEMs share a public key length it did not surface at all: the client sent a header advertising a KEM it had not used. Both constructors now reject it with `UnsupportedCipherSuite`, through the `supportsKeyConfig` predicate `KeyConfig.select` uses.

### Changed

- `examples/` is typechecked. `tsconfig.bench.json` becomes `tsconfig.node.json` and covers both; the examples ran through `tsx`, which strips types without checking them.
- Property tests get a 30s timeout, up from the 5s default. `props-framing` timed out under parallel load while passing on its own.
- `parseKeyConfigs` skips configs naming a KEM, KDF, or AEAD this library lacks instead of rejecting the whole list, so a gateway adding one does not take down the entries a client can still use. Structural damage still rejects the list, since malformed bytes may be tampering rather than registry evolution, and `parseKeyConfig` runs those checks first so a config that is both damaged and unimplementable is rejected rather than skipped. An all-unsupported list now returns `[]`; pair it with `KeyConfig.select`.
- `parseKeyConfig` throws `UnsupportedCipherSuite`, not `InvalidKeyConfig`, for a KEM it does not implement or a config whose every symmetric algorithm it lacks. Callers matching on `InvalidKeyConfig` for those cases need updating.
- `parseKeyConfig` keeps a config's implemented `(KDF, AEAD)` pairs when it lacks another, rather than dropping the config, per RFC 9458 Section 3.1.
- The chunked client and server throw `RangeError` for a `maxChunkSize` that is not a positive integer, or a `maxFrameSize` below one AEAD tag. A `maxChunkSize` of 0 hung `createChunkerTransform` on zero-length reads; a non-integer silently disabled chunking. `RangeError` rather than `OHTTPError`: this is API misuse, not a protocol condition a peer can trigger.

### Security

- The incremental chunked response contexts claimed their chunk counter *after* awaiting the AEAD call, so two `sealChunk` calls issued before the first resolved sealed at the same counter, reusing an (AEAD key, nonce) pair, which AES-GCM does not survive. `openChunk` had the same shape, failing the second concurrent call and misaligning every chunk after it. Both claim the counter synchronously now, as the streaming transforms already did, and `openFinalChunk` marks the context finished synchronously too. Sequential callers and the wire format are unaffected.

## [0.4.1] - 2026-08-19

### Added

- Workers CI: the suite runs in workerd (`npm run test:workers`). The three ChaCha20-Poly1305 tests skip there; workerd's WebCrypto has none.
- `check:treeshake`, in CI. It bundles the constant, framing, and key config exports out of `dist/index.mjs` and fails if an unexpected dependency survives.
- `typecheck`, in CI. It had never run there.

### Changed

- Updated bhttp-ts to 0.5.1 and quicvarint to 0.2.1. Packaging only, both ship their source once instead of inlining it into every sourcemap. No published JS changed.
- Improved tree shaking to reduce downstream build size. A client or server export now bundles to 17.6 kB (5.3 kB gzipped), the constant exports reach no dependency at all. The published package drops from 104.8 to 85.2 kB packed, 522.6 to 404.9 kB unpacked.
- Dropped `engines: node >=24`. Nothing needed it.
- The chunked contexts now key their HPKE and AEAD state on module-private symbols instead of `_`-prefixed properties, so the crypto state no longer appears on the published types.

### Fixed

- The chunked seal and open contexts reject a chunk after the final one with `ChunkSequenceError` instead of producing a message the peer would reject.

## [0.4.0] - 2026-08-18

### Added

- `maxFrameSize` option on the chunked client and server, with `DEFAULT_MAX_FRAME_SIZE`. The decrypt path previously buffered whatever a peer declared — a non-final frame length is read from the wire before any authentication runs, and the final chunk carries no length at all — so an unauthenticated peer could pin ~2 GiB, or stream indefinitely after the 0-length marker. Both are now capped, rejecting over-limit frames with `ChunkLimitExceeded`. The default derives from `maxChunkSize` plus the 16-byte AEAD tag, so a peer pair is never configured to reject frames it is willing to send.

### Changed

- The four buffer-path chunked methods (`ChunkedOHTTPClient.encapsulate` / `decapsulateResponse`, `ChunkedOHTTPServer.decapsulate` / `encapsulateResponse`) now run through the same streaming transforms as the Request/Response API, so per-chunk AEAD calls overlap instead of serializing one per `await`. Wire format is unchanged.
- Bumped `bhttp-ts` 0.4.5 → 0.5.0 and `quicvarint` 0.1.7 → 0.2.0. Holding `quicvarint` at 0.1.7 installed two copies, and the 0.1.7 build's `read()` returns wrapped, sometimes negative, values for 8-byte varints above `MAX`.
- Bumped `hpke` 1.1.2 → 1.1.4
- Migrated to TypeScript 7 and bumped dev dependencies
- `npm run check:package` runs `publint` and `attw --pack` against the packed tarball, checking the exports map and that the `.d.mts`/`.d.cts` pair resolves for both CJS and ESM consumers

## [0.3.5] - 2026-06-11

### Changed

- Chunked streaming decryption keeps a small window of AEAD opens in flight rather than one per `await`, overlapping the per-call WebCrypto latency that otherwise serializes the stream. Output order is preserved, and rejections are captured at issue time so an abandoned window never surfaces an unhandled rejection.
- Bumped `hpke` 1.1.1 → 1.1.2 and `bhttp-ts` 0.4.4 → 0.4.5 for performance
- Consolidated the benchmark suite into one set (deterministic `overlap`/`alloc` benches, vitest benches, and a `trace` export), with shared fixtures and a `bench/README.md`

## [0.3.4] - 2026-06-08

### Changed

- Bumped `bhttp-ts` 0.4.3 → 0.4.4, whose decoder now accepts the truncated messages allowed by RFC 9292 Section 3.8

### Fixed

- Chunked OHTTP decryption now rejects two malformed inputs that draft-ietf-ohai-chunked-ohttp-08 requires erroring on: a stream that ends without a final (0-length prefix) chunk, and a non-final chunk that decrypts to zero-length plaintext. Both were previously accepted as valid.

## [0.3.3] - 2026-06-07

### Fixed

- Chunked OHTTP decryption no longer fails when a frame — in particular the final chunk — arrives split across multiple stream reads (e.g. TCP/TLS-sized `fetch()` body chunks). The final chunk, which is delimited by end-of-stream, is now buffered until end-of-stream before being decrypted instead of decrypted eagerly on a possibly-truncated buffer.

### Changed

- Bumped `bhttp-ts` 0.4.2 → 0.4.3, making the streaming decoder O(n) instead of O(n²) on many small pushes (the chunked OHTTP decode path)
- Streaming encrypt/decrypt and chunker transforms now use an offset-cursor buffer (O(n) instead of O(n²) on fragmented input or when many frames are buffered at once), emit the frame length prefix and ciphertext without copying the ciphertext, and pass decoder views directly to AEAD open — reducing allocations on the chunked OHTTP hot path
- Byte-level chunked `encapsulate`/`decapsulate` and request/response splitting now use zero-copy `subarray` views instead of `slice` copies, including the per-chunk buffer advance that was previously O(n²)

### Added

- `bench/streaming.bench.ts` — isolates the streaming transform layer (chunker + encrypt/decrypt) from the KEM to measure per-chunk plumbing cost across realistic and fragmented read patterns

## [0.3.2] - 2026-06-06

### Added

- `sideEffects: false` to enable tree-shaking in consumer bundlers

### Changed

- Replaced the vendored `bhttp-js` tarball with the published [`bhttp-ts`](https://www.npmjs.com/package/bhttp-ts) package, declared as a runtime dependency and externalized from the bundle (roughly halves the published bundle size)
- Bumped `hpke` 1.1.0 → 1.1.1 and `quicvarint` 0.1.6 → 0.1.7
- Pinned `tsdown` build tooling to an exact version

### Removed

- Vendored `bhttp-js-0.4.0.tgz` tarball and `file:` dependency

## [0.3.1] - 2026-06-03

### Added

- Pluggable response crypto via HPKE factories

### Changed

- Bumped `hpke` 1.0.6 → 1.1.0
- Migrated build tooling from tsup to tsdown
- Bumped dev dependencies

## [0.3.0] - 2026-03-17

### Added

- Bun runtime support via X25519 WebCrypto polyfill
- CI testing across Node, Bun, and browser runtimes

### Changed

- **Breaking:** `encapsulateRequest` now returns `RequestInit` instead of `Request`
- Switched package manager from pnpm to npm
- Switched to Node 24
- Updated dependencies

## [0.2.4] - 2026-03-11

### Fixed

- Bundle `bhttp-js` into dist to avoid `file:` dependency issues when installing from npm
- Handle undefined `SharedArrayBuffer` in browsers without COOP/COEP headers

## [0.2.3] - 2026-03-11

### Fixed

- Browser compatibility: handle undefined `SharedArrayBuffer` in browsers without COOP/COEP headers

## [0.2.2] - 2026-03-10

### Fixed

- Include the `vendor/` directory in the published npm package, fixing `file:` dependency resolution

## [0.2.1] - 2026-03-10

### Added

- Request/Response API for chunked OHTTP

### Changed

- Stream chunked OHTTP bodies via `TransformStream`
- Vendored `bhttp-js` and removed the `@dajiaji/bhttp` dependency

### Fixed

- BHTTP decoder dropped chunks when the decoder returned multiple content events

## [0.2.0] - 2026-03-08

### Added

- Request/Response API: high-level `encapsulateRequest` / `decapsulateRequest` for HTTP messages
- Automatic Binary HTTP encoding via `@dajiaji/bhttp`

### Changed

- **Breaking:** `@dajiaji/bhttp` is now a required dependency (peer dependency removed)

## [0.1.0] - 2026-03-08

### Added

- RFC 9458 Oblivious HTTP (core protocol)
- Chunked OHTTP streaming (draft-ietf-ohai-chunked-ohttp-08)
- Incremental header support (draft-ietf-httpbis-incremental-04)
- Multiple cipher suites: X25519, P-256, P-384, P-521
- Multi-key server for key rotation
- WebCrypto-based implementation for browsers, Workers, and Node.js 22+
