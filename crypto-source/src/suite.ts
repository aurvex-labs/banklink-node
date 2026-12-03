/**
 * Algorithm suites (contract 00 §2, §2a). A public key's decoded length says which algorithm it
 * belongs to, so no message format, API field or database column needs a separate suite tag, and
 * every value stays bound to its key (kid, hostKeyId and rootKeyId hash the full public key).
 *
 * | Role                | Suite 1 (classical)  | Suite 2 (post-quantum hybrid)                     |
 * |---------------------|----------------------|---------------------------------------------------|
 * | Encryption (HPKE)   | X25519, 32-byte pub  | X-Wing = ML-KEM-768 + X25519, 1216-byte pub       |
 * | Signatures          | Ed25519, 32-byte pub | Ed25519 + ML-DSA-65 composite, 32+1952-byte pub   |
 *
 * Both suites use HKDF-SHA256 and AES-256-GCM, which are already quantum-safe.
 */
import { b64uDecode } from "./encoding.js";
import { fail } from "./errors.js";

export type KemKind = "x25519" | "xwing";
export type SigKind = "ed25519" | "ed25519-mldsa65";

export const X25519_PUBLIC_KEY_LENGTH = 32;
export const XWING_PUBLIC_KEY_LENGTH = 1216;
export const XWING_ENC_LENGTH = 1120;
export const ED25519_PUBLIC_KEY_LENGTH = 32;
export const ED25519_SIGNATURE_LENGTH = 64;
export const MLDSA65_PUBLIC_KEY_LENGTH = 1952;
export const MLDSA65_SIGNATURE_LENGTH = 3309;
export const HYBRID_SIG_PUBLIC_KEY_LENGTH = ED25519_PUBLIC_KEY_LENGTH + MLDSA65_PUBLIC_KEY_LENGTH;
export const HYBRID_SIGNATURE_LENGTH = ED25519_SIGNATURE_LENGTH + MLDSA65_SIGNATURE_LENGTH;
/** Private signing keys: an Ed25519 seed, or Ed25519 seed ‖ ML-DSA-65 seed. */
export const HYBRID_SIG_PRIVATE_KEY_LENGTH = 64;

const KEM_BY_LENGTH: Record<number, KemKind> = { [X25519_PUBLIC_KEY_LENGTH]: "x25519", [XWING_PUBLIC_KEY_LENGTH]: "xwing" };
const SIG_BY_LENGTH: Record<number, SigKind> = { [ED25519_PUBLIC_KEY_LENGTH]: "ed25519", [HYBRID_SIG_PUBLIC_KEY_LENGTH]: "ed25519-mldsa65" };

/** Decode an encryption public key (b64u) of either suite. Throws format_invalid otherwise. */
export function decodeEncPublicKey(pub: string): { kem: KemKind; bytes: Uint8Array } {
  const bytes = b64uDecode(pub);
  const kem = KEM_BY_LENGTH[bytes.length];
  if (!kem) fail("format_invalid", "unexpected encryption key length");
  return { kem, bytes };
}

/** Decode a signing public key (b64u) of either suite. Throws format_invalid otherwise. */
export function decodeSigPublicKey(pub: string): { sig: SigKind; bytes: Uint8Array } {
  const bytes = b64uDecode(pub);
  const sig = SIG_BY_LENGTH[bytes.length];
  if (!sig) fail("format_invalid", "unexpected signing key length");
  return { sig, bytes };
}

export const kemOf = (encPub: string): KemKind => decodeEncPublicKey(encPub).kem;
export const sigOf = (sigPub: string): SigKind => decodeSigPublicKey(sigPub).sig;

/** True when data sealed to this encryption key resists "harvest now, decrypt later". */
export const isPostQuantumEncKey = (encPub: string): boolean => kemOf(encPub) === "xwing";
/** True when signatures by this key stay unforgeable against a quantum attacker. */
export const isPostQuantumSigKey = (sigPub: string): boolean => sigOf(sigPub) === "ed25519-mldsa65";
