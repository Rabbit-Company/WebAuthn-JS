import { WebAuthnError } from "./errors.ts";

/** Values supported by the CBOR decoder. */
export type CborValue = number | bigint | string | boolean | null | undefined | Uint8Array | CborValue[] | Map<CborValue, CborValue>;

const MAX_DEPTH = 16;

function fail(message: string): never {
	throw new WebAuthnError("invalid-response", `Invalid CBOR: ${message}`);
}

/** Decode one CBOR value and return its end offset. */
export function decodeCborPrefix(bytes: Uint8Array, offset = 0): { value: CborValue; end: number } {
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	let position = offset;

	const need = (count: number) => {
		if (count < 0 || position + count > bytes.length) fail("unexpected end of data");
	};

	const read = (count: number, get: (at: number) => number | bigint): number | bigint => {
		need(count);
		const value = get(position);
		position += count;
		return value;
	};

	const length = (info: number): number | bigint => {
		if (info < 24) return info;
		if (info === 24) return read(1, (at) => view.getUint8(at));
		if (info === 25) return read(2, (at) => view.getUint16(at));
		if (info === 26) return read(4, (at) => view.getUint32(at));
		if (info === 27) {
			const value = read(8, (at) => view.getBigUint64(at)) as bigint;
			return value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : value;
		}
		return fail(info === 31 ? "indefinite lengths are not allowed" : "reserved additional information");
	};

	const size = (info: number): number => {
		const value = length(info);
		if (typeof value !== "number") fail("length is too large");
		need(value);
		return value;
	};

	const item = (depth: number): CborValue => {
		if (depth > MAX_DEPTH) fail("nesting is too deep");
		need(1);
		const initial = bytes[position++] as number;
		const major = initial >> 5;
		const info = initial & 0x1f;

		switch (major) {
			case 0:
				return length(info);
			case 1: {
				const value = length(info);
				return typeof value === "number" ? -1 - value : -1n - value;
			}
			case 2: {
				const count = size(info);
				position += count;
				return bytes.slice(position - count, position);
			}
			case 3: {
				const count = size(info);
				position += count;
				try {
					return new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(position - count, position));
				} catch {
					return fail("text is not UTF-8");
				}
			}
			case 4: {
				const count = length(info);
				if (typeof count !== "number" || count > bytes.length - position) fail("array is too long");
				return Array.from({ length: count }, () => item(depth + 1));
			}
			case 5: {
				const count = length(info);
				if (typeof count !== "number" || count * 2 > bytes.length - position) fail("map is too long");
				const map = new Map<CborValue, CborValue>();
				for (let i = 0; i < count; i++) {
					const key = item(depth + 1);
					if (map.has(key)) fail("duplicate map key");
					map.set(key, item(depth + 1));
				}
				return map;
			}
			case 6:
				length(info);
				return item(depth + 1);
			default:
				if (info === 20) return false;
				if (info === 21) return true;
				if (info === 22) return null;
				if (info === 23) return undefined;
				if (info === 25) return halfFloat(read(2, (at) => view.getUint16(at)) as number);
				if (info === 26) return read(4, (at) => view.getFloat32(at)) as number;
				if (info === 27) return read(8, (at) => view.getFloat64(at)) as number;
				return fail("unsupported simple value");
		}
	};

	const value = item(0);

	return { value, end: position };
}

function halfFloat(bits: number): number {
	const exponent = (bits >> 10) & 0x1f;
	const fraction = bits & 0x3ff;
	const sign = bits & 0x8000 ? -1 : 1;

	if (exponent === 0) return sign * 2 ** -14 * (fraction / 1024);
	if (exponent === 31) return fraction ? NaN : sign * Infinity;
	return sign * 2 ** (exponent - 15) * (1 + fraction / 1024);
}

/** Decode exactly one CBOR value and reject trailing bytes. */
export function decodeCbor(bytes: Uint8Array): CborValue {
	const { value, end } = decodeCborPrefix(bytes);
	if (end !== bytes.length) fail("unexpected data after the value");

	return value;
}
