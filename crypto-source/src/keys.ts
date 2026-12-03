import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { b64u, b64uDecode, concatBytes, signingBytes, utf8 } from "./encoding.js";
import { fail } from "./errors.js";
import {
  decodeEncPublicKey, decodeSigPublicKey, ED25519_SIGNATURE_LENGTH, HYBRID_SIGNATURE_LENGTH, HYBRID_SIG_PRIVATE_KEY_LENGTH,
  isPostQuantumEncKey, isPostQuantumSigKey,
} from "./suite.js";
import { defaultClock, defaultRng, isTimestamp, toTimestamp, type RuntimeOpts } from "./runtime.js";

export const SEED_PREFIX = "blseed_v1_";
const KDF_SALT = utf8("banklink/v1");
const KDF_SALT_V2 = utf8("banklink/v2");

/**
 * Customer key suites (contract 00 §4). The same seed derives both; suite 2 uses separate HKDF labels,
 * so its keys are independent of suite 1's and an attacker who later breaks the classical keys learns nothing about them.
 * - 1: X25519 + Ed25519 (classical; existing registrations)
 * - 2: X-Wing (ML-KEM-768 + X25519) + Ed25519/ML-DSA-65 composite (post-quantum hybrid)
 */
export type CustomerKeySuite = 1 | 2;
export const LATEST_CUSTOMER_KEY_SUITE: CustomerKeySuite = 2;

export interface CustomerPublicKey {
  kid: string;
  encPub: string;
  sigPub: string;
}

export interface CustomerKeys extends CustomerPublicKey {
  encPriv: Uint8Array;
  sigPriv: Uint8Array;
}

export interface Ed25519KeyPair {
  publicKey: string;
  privateKey: Uint8Array;
}

// ── ids ──────────────────────────────────────────────────────────────────────

/** Hashes the full public keys, so a kid also pins the suite. Enc and sig suites may differ (hosted job signers). */
export function computeKid(encPub: string, sigPub: string): string {
  return "ck_" + b64u(sha256(concatBytes(decodeEncPublicKey(encPub).bytes, decodeSigPublicKey(sigPub).bytes))).slice(0, 22);
}
export const computeHostKeyId = (pub: string): string => "wh_" + b64u(sha256(decodeSigPublicKey(pub).bytes)).slice(0, 16);
export const computeRootKeyId = (pub: string): string => "wr_" + b64u(sha256(decodeSigPublicKey(pub).bytes)).slice(0, 16);

/** Suite of a customer public key: 2 only when both halves are post-quantum. */
export function customerKeySuite(k: CustomerPublicKey): CustomerKeySuite {
  return isPostQuantumEncKey(k.encPub) && isPostQuantumSigKey(k.sigPub) ? 2 : 1;
}

// ── seed ─────────────────────────────────────────────────────────────────────

export const generateSeed = (opts: RuntimeOpts = {}): Uint8Array => (opts.rng ?? defaultRng)(32);

export const encodeSeed = (seed: Uint8Array): string => {
  if (seed.length !== 32) fail("key_invalid", "seed must be 32 bytes");
  return SEED_PREFIX + b64u(seed);
};

export function decodeSeed(text: string): Uint8Array {
  const t = typeof text === "string" ? text.trim() : "";
  if (!t.startsWith(SEED_PREFIX)) fail("key_invalid", "not a BankLink key (expected blseed_v1_…)");
  try {
    return b64uDecode(t.slice(SEED_PREFIX.length), 32);
  } catch {
    fail("key_invalid", "malformed BankLink key");
  }
}

/**
 * Derive a customer's key pairs from the seed. `suite` defaults to 1 so existing callers keep their
 * registered kid; new registrations should pass LATEST_CUSTOMER_KEY_SUITE.
 */
export function deriveCustomerKeys(seed: Uint8Array, opts: { suite?: CustomerKeySuite } = {}): CustomerKeys {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) fail("key_invalid", "seed must be 32 bytes");
  const suite = opts.suite ?? 1;
  if (suite === 2) {
    // X-Wing private keys are a 32-byte seed; the composite signing key is Ed25519 seed ‖ ML-DSA-65 seed.
    const encPriv = hkdf(sha256, seed, KDF_SALT_V2, utf8("bl/enc/xwing/v2"), 32);
    const sigPriv = hkdf(sha256, seed, KDF_SALT_V2, utf8("bl/sig/ed25519-mldsa65/v2"), HYBRID_SIG_PRIVATE_KEY_LENGTH);
    const encPub = b64u(ml_kem768_x25519.keygen(encPriv).publicKey);
    const sigPub = signingPublicKey(sigPriv);
    return { kid: computeKid(encPub, sigPub), encPub, sigPub, encPriv, sigPriv };
  }
  if (suite !== 1) fail("key_invalid", "unknown key suite");
  const encPriv = hkdf(sha256, seed, KDF_SALT, utf8("bl/enc/v1"), 32);
  const sigPriv = hkdf(sha256, seed, KDF_SALT, utf8("bl/sig/v1"), 32);
  const encPub = b64u(x25519.getPublicKey(encPriv));
  const sigPub = b64u(ed25519.getPublicKey(sigPriv));
  return { kid: computeKid(encPub, sigPub), encPub, sigPub, encPriv, sigPriv };
}

/** The seed's keys whose kid is `kid`, in whichever suite; null when the seed has no such key. */
export function deriveCustomerKeysForKid(seed: Uint8Array, kid: string): CustomerKeys | null {
  for (const suite of [1, 2] as const) {
    const k = deriveCustomerKeys(seed, { suite });
    if (k.kid === kid) return k;
    k.encPriv.fill(0); k.sigPriv.fill(0);
  }
  return null;
}

export const publicPart = (k: CustomerPublicKey): CustomerPublicKey => ({ kid: k.kid, encPub: k.encPub, sigPub: k.sigPub });

/** Throws unless kid matches the two public keys. */
export function assertCustomerPublicKey(k: unknown): CustomerPublicKey {
  const c = k as CustomerPublicKey;
  if (!c || typeof c !== "object" || typeof c.kid !== "string" || typeof c.encPub !== "string" || typeof c.sigPub !== "string") {
    fail("key_invalid", "malformed customer key");
  }
  let kid: string;
  try {
    kid = computeKid(c.encPub, c.sigPub);
  } catch {
    fail("key_invalid", "malformed customer key");
  }
  if (kid !== c.kid) fail("key_invalid", "kid does not match public keys");
  return { kid: c.kid, encPub: c.encPub, sigPub: c.sigPub };
}

// ── generic key pairs (worker host / temp / root) ────────────────────────────

export function generateEd25519KeyPair(opts: RuntimeOpts = {}): Ed25519KeyPair {
  const privateKey = (opts.rng ?? defaultRng)(32);
  return { privateKey, publicKey: b64u(ed25519.getPublicKey(privateKey)) };
}

export const ed25519PublicKey = (privateKey: Uint8Array): string => b64u(ed25519.getPublicKey(privateKey));


export function generateX25519KeyPair(opts: RuntimeOpts = {}): { publicKey: string; privateKey: Uint8Array } {
  const privateKey = (opts.rng ?? defaultRng)(32);
  return { privateKey, publicKey: b64u(x25519.getPublicKey(privateKey)) };
}

/** X-Wing (ML-KEM-768 + X25519) key pair. The private key is the 32-byte X-Wing seed. */
export function generateXWingKeyPair(opts: RuntimeOpts = {}): { publicKey: string; privateKey: Uint8Array } {
  const privateKey = (opts.rng ?? defaultRng)(32);
  return { privateKey, publicKey: b64u(ml_kem768_x25519.keygen(privateKey).publicKey) };
}

/** Worker per-job temporary key. Post-quantum (X-Wing) unless `classical` is set for old clients. */
export function generateWorkerTempKeyPair(opts: RuntimeOpts & { classical?: boolean } = {}): { publicKey: string; privateKey: Uint8Array } {
  return opts.classical ? generateX25519KeyPair(opts) : generateXWingKeyPair(opts);
}

/** Composite Ed25519 + ML-DSA-65 signing key pair (worker hosts, roots). Private key: 64 bytes (two seeds). */
export function generateHybridSigningKeyPair(opts: RuntimeOpts = {}): Ed25519KeyPair {
  const privateKey = (opts.rng ?? defaultRng)(HYBRID_SIG_PRIVATE_KEY_LENGTH);
  return { privateKey, publicKey: signingPublicKey(privateKey) };
}

/** Public key for a signing private key of either suite (32-byte Ed25519 seed, or 64-byte composite). */
export function signingPublicKey(privateKey: Uint8Array): string {
  if (privateKey.length === 32) return b64u(ed25519.getPublicKey(privateKey));
  if (privateKey.length !== HYBRID_SIG_PRIVATE_KEY_LENGTH) fail("key_invalid", "bad signing key length");
  const ml = ml_dsa65.keygen(privateKey.subarray(32));
  try {
    return b64u(concatBytes(ed25519.getPublicKey(privateKey.subarray(0, 32)), ml.publicKey));
  } finally {
    ml.secretKey.fill(0);
  }
}

// ── signatures ───────────────────────────────────────────────────────────────

/**
 * Composite signatures (00 §2a) sign M' = utf8("bl/sig/ed25519-mldsa65/v2") || 0x0A || signingBytes(domain, obj)
 * with both Ed25519 and ML-DSA-65 (pure, empty context), and the signature is ed25519Sig ‖ mldsaSig. Both must verify.
 * The prefix means a composite component can never pass as a suite-1 signature. Offline signers produce the two
 * halves over the same M' bytes with `openssl pkeyutl -sign -rawin` (ML-DSA needs OpenSSL ≥ 3.5) or Cloud KMS.
 */
export const HYBRID_SIG_PREFIX = "bl/sig/ed25519-mldsa65/v2";
export const hybridSigningInput = (msg: Uint8Array): Uint8Array => concatBytes(utf8(HYBRID_SIG_PREFIX + "\n"), msg);

export function signBytes(msg: Uint8Array, privateKey: Uint8Array): Uint8Array {
  if (privateKey.length === 32) return ed25519.sign(msg, privateKey);
  if (privateKey.length !== HYBRID_SIG_PRIVATE_KEY_LENGTH) fail("key_invalid", "bad signing key length");
  const m = hybridSigningInput(msg);
  const ml = ml_dsa65.keygen(privateKey.subarray(32));
  try {
    return concatBytes(ed25519.sign(m, privateKey.subarray(0, 32)), ml_dsa65.sign(m, ml.secretKey));
  } finally {
    ml.secretKey.fill(0);
  }
}

/** Strict RFC 8032 Ed25519 (no ZIP-215 leniency); composite keys need both halves. Never throws: returns false. */
export function verifyBytes(msg: Uint8Array, signature: Uint8Array, publicKey: string): boolean {
  try {
    const { sig, bytes: pub } = decodeSigPublicKey(publicKey);
    if (sig === "ed25519") {
      return signature.length === ED25519_SIGNATURE_LENGTH && ed25519.verify(signature, msg, pub, { zip215: false });
    }
    if (signature.length !== HYBRID_SIGNATURE_LENGTH) return false;
    const m = hybridSigningInput(msg);
    const edOk = ed25519.verify(signature.subarray(0, ED25519_SIGNATURE_LENGTH), m, pub.subarray(0, 32), { zip215: false });
    const mlOk = ml_dsa65.verify(signature.subarray(ED25519_SIGNATURE_LENGTH), m, pub.subarray(32));
    return edOk && mlOk;
  } catch {
    return false;
  }
}

export function signDomain(domain: string, obj: unknown, privateKey: Uint8Array): string {
  return b64u(signBytes(signingBytes(domain, obj), privateKey));
}

export function verifyDomain(domain: string, obj: unknown, signature: string, publicKey: string): boolean {
  try {
    return verifyBytes(signingBytes(domain, obj), b64uDecode(signature), publicKey);
  } catch {
    return false;
  }
}

// ── key registration (00 §4) ─────────────────────────────────────────────────

export interface KeyRegistration {
  v: 1;
  type: "bl.key_registration";
  orgId: string;
  kid: string;
  encPub: string;
  sigPub: string;
  createdAt: string;
}

export function signKeyRegistration(keys: CustomerKeys, orgId: string, opts: RuntimeOpts = {}): { registration: KeyRegistration; signature: string } {
  const registration: KeyRegistration = {
    v: 1,
    type: "bl.key_registration",
    orgId,
    kid: keys.kid,
    encPub: keys.encPub,
    sigPub: keys.sigPub,
    createdAt: toTimestamp((opts.now ?? defaultClock)()),
  };
  return { registration, signature: signDomain("bl/key-registration/v1", registration, keys.sigPriv) };
}

/** Returns the verified public key. Throws key_invalid on any problem. */
export function verifyKeyRegistration(registration: unknown, signature: string, expectedOrgId: string): CustomerPublicKey {
  const r = registration as KeyRegistration;
  if (!r || r.v !== 1 || r.type !== "bl.key_registration" || typeof r.orgId !== "string" || !isTimestamp(r.createdAt)) {
    fail("key_invalid", "malformed registration");
  }
  if (r.orgId !== expectedOrgId) fail("key_invalid", "registration is for another org");
  const pub = assertCustomerPublicKey(r);
  const clean: KeyRegistration = { v: 1, type: "bl.key_registration", orgId: r.orgId, kid: r.kid, encPub: r.encPub, sigPub: r.sigPub, createdAt: r.createdAt };
  if (!verifyDomain("bl/key-registration/v1", clean, signature, pub.sigPub)) fail("key_invalid", "bad registration signature");
  return pub;
}
