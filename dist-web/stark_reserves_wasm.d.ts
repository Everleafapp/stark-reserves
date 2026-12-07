/* tslint:disable */
/* eslint-disable */

/**
 * Checks a user's inclusion file (card-float or vault-totals) against a proof.json or a bare
 * statement. Returns `{ ok, reason, index?, value? }`. Verify the proof as well.
 */
export function checkInclusion(proof_or_statement_json: string, inclusion_json: string): any;

/**
 * Verifies a proof.json (text) against a statement (text, or "" for the embedded statement).
 * Returns `{ ok, reason, kind?, statement_hash?, security_bits?, sample? }`.
 */
export function verify(proof_json: string, statement_json: string): any;

/**
 * Same as `verify` but returns the result as a JSON string.
 */
export function verifyToString(proof_json: string, statement_json: string): string;

/**
 * Version of the verifier, e.g. "stark-reserves 0.1.0".
 */
export function version(): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly checkInclusion: (a: number, b: number, c: number, d: number) => any;
    readonly verify: (a: number, b: number, c: number, d: number) => any;
    readonly verifyToString: (a: number, b: number, c: number, d: number) => [number, number];
    readonly version: () => [number, number];
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
