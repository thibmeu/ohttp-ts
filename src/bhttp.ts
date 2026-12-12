import {
	BHttpDecoder,
	BHttpEncoder,
	MessageLimitExceededError,
	MetadataLimitExceededError,
	type Padding,
	padmeWithFloor,
} from "bhttp-ts";

import { OHTTPError, OHTTPErrorCode } from "./errors.ts";

let encoder: BHttpEncoder | undefined;
let decoder: BHttpDecoder | undefined;

export const bhttpEncoder = (): BHttpEncoder => (encoder ??= new BHttpEncoder());
export const bhttpDecoder = (): BHttpDecoder => (decoder ??= new BHttpDecoder());

export const DEFAULT_PADDING = /* @__PURE__ */ padmeWithFloor(1024);

// Buffered OHTTP forbids 100-continue (RFC 9458 §5.1). Chunked OHTTP permits incremental 1xx responses.
export function rejectContinue(request: Request): void {
	if (
		request.headers
			.get("expect")
			?.split(",")
			.some((v) => v.trim().toLowerCase() === "100-continue")
	) {
		throw new OHTTPError(OHTTPErrorCode.InvalidMessage);
	}
}

export function resolvePadding(value: Padding, maxMessageSize: number): Padding {
	if (typeof value === "function") {
		const minimum = value(1);
		if (!Number.isSafeInteger(minimum) || minimum < 1) {
			throw new RangeError("padding must return a safe integer >= size");
		}
		if (minimum > maxMessageSize)
			throw new RangeError(
				"minimum padded size exceeds maxMessageSize (set padding: 0 or a lower floor)",
			);
		return value;
	}
	if (!Number.isSafeInteger(value) || value < 0) {
		throw new RangeError(`padding must be a non-negative safe integer, got ${value}`);
	}
	if (value > maxMessageSize)
		throw new RangeError(
			"minimum padded size exceeds maxMessageSize (set padding: 0 or a lower floor)",
		);
	return value;
}

export function mapBhttpEncodingError(error: unknown): unknown {
	return error instanceof MessageLimitExceededError || error instanceof MetadataLimitExceededError
		? new OHTTPError(OHTTPErrorCode.MessageTooLarge)
		: error;
}

/**
 * Keep the code a decryption pipeline raised and report Binary HTTP size limits
 * as MessageTooLarge; anything else is a framing error.
 */
export function asInvalidMessage(error: unknown): OHTTPError {
	const mapped = mapBhttpEncodingError(error);
	return mapped instanceof OHTTPError ? mapped : new OHTTPError(OHTTPErrorCode.InvalidMessage);
}
