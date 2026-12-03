import { CipherSuite, Aes256Gcm, HkdfSha256 } from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";
import { XWing } from "@hpke/hybridkem-x-wing";
import { b64u, b64uDecode, concatBytes, utf8 } from "./encoding.js";
import { fail, type CeremonyErrorCode } from "./errors.js";
import { defaultRng, type Rng } from "./runtime.js";
import { decodeEncPublicKey, XWING_ENC_LENGTH, type KemKind } from "./suite.js";

/**
 * HPKE base mode with HKDF-SHA256 / AES-256-GCM and one of two KEMs (contract 00 §2, §2a):
 * - suite 1: DHKEM(X25519, HKDF-SHA256), KEM id 0x0020, enc 32 bytes
 * - suite 2: X-Wing (ML-KEM-768 + X25519 hybrid), KEM id 0x647A, enc 1120 bytes
 * The KEM id is part of HPKE's key schedule, so a value sealed under one suite never opens under the other.
 */
const SUITES: Record<KemKind, { suite: CipherSuite; encLen: number; ekmLen: number }> = {
  x25519: { suite: new CipherSuite({ kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() }), encLen: 32, ekmLen: 32 },
  xwing: { suite: new CipherSuite({ kem: new XWing(), kdf: new HkdfSha256(), aead: new Aes256Gcm() }), encLen: XWING_ENC_LENGTH, ekmLen: 64 },
};

const toAB = (b: Uint8Array): ArrayBuffer => b.slice().buffer as ArrayBuffer;

/**
 * Seal `pt` to a public key (b64u) of either suite; the key's length picks the KEM. Returns b64u(enc || ct).
 * The library generates the ephemeral key itself unless a non-default rng is supplied
 * (only test-vector generation does that).
 */
export async function hpkeSeal(recipientPub: string, info: string, aad: Uint8Array, pt: Uint8Array, rng: Rng = defaultRng): Promise<string> {
  const { kem, bytes } = decodeEncPublicKey(recipientPub);
  const { suite, ekmLen } = SUITES[kem];
  const recipientPublicKey = await suite.kem.importKey("raw", toAB(bytes), true);
  const params = rng === defaultRng
    ? { recipientPublicKey, info: utf8(info) }
    : { recipientPublicKey, info: utf8(info), ekm: toAB(rng(ekmLen)) };
  const { enc, ct } = await suite.seal(params, pt, aad);
  return b64u(concatBytes(new Uint8Array(enc), new Uint8Array(ct)));
}

/**
 * Open b64u(enc || ct). `recipientPub` is the public half of `recipientPriv` and picks the KEM
 * (both suites use 32-byte private keys, so the private key alone can't). Any failure → CeremonyError(failCode).
 */
export async function hpkeOpen(recipientPriv: Uint8Array, recipientPub: string, info: string, aad: Uint8Array, sealed: string, failCode: CeremonyErrorCode): Promise<Uint8Array> {
  let bytes: Uint8Array;
  let kem: KemKind;
  try {
    bytes = b64uDecode(sealed);
    kem = decodeEncPublicKey(recipientPub).kem;
  } catch {
    fail(failCode);
  }
  const { suite, encLen } = SUITES[kem];
  if (bytes.length < encLen + 16) fail(failCode);
  try {
    const recipientKey = await suite.kem.importKey("raw", toAB(recipientPriv), false);
    const pt = await suite.open(
      { recipientKey, enc: toAB(bytes.subarray(0, encLen)), info: utf8(info) },
      bytes.subarray(encLen),
      aad,
    );
    return new Uint8Array(pt);
  } catch {
    fail(failCode);
  }
}
