import { utils } from "ssh2";

/**
 * ssh2 1.17's `utils.generateKeyPairSync("ed25519")` drops a leading zero byte of the
 * public key about 1 time in 256: the public blob comes out 50 bytes (a 31-byte key)
 * instead of 51, the OpenSSH container is malformed, and ssh2 itself then refuses the
 * private key -- `utils.parseKey` returns "Malformed OpenSSH private key" and
 * `new Server({ hostKeys: [priv] })` throws "Cannot parse privateKey". A suite that makes
 * its keys at module load or in a beforeAll then fails as a whole, at random.
 *
 * `ed25519KeyPair` generates, checks the pair the way ssh2 will use it, and retries a
 * bad one. A good pair is one where `utils.parseKey(private, passphrase)` returns a
 * key (not an Error) and the public line's blob is the 51 bytes an ed25519 key encodes
 * to (4 + "ssh-ed25519" + 4 + 32).
 */

export interface Ed25519KeyPair {
  /** OpenSSH-format private key, as ssh2 emits it. */
  private: string;
  /** `ssh-ed25519 <base64>` public line. */
  public: string;
}

export interface Ed25519KeyOptions {
  /** Encrypt the private key: all three are required together, as ssh2 requires. */
  passphrase?: string;
  cipher?: string;
  rounds?: number;
}

/** The generator, injectable so the retry path can be forced in a test. */
export type Ed25519Generator = (opts?: Ed25519KeyOptions) => Ed25519KeyPair;

const ED25519_BLOB_LENGTH = 51;
const MAX_ATTEMPTS = 32;

const ssh2Generator: Ed25519Generator = (opts) =>
  opts?.passphrase !== undefined
    ? utils.generateKeyPairSync("ed25519", {
        passphrase: opts.passphrase,
        cipher: opts.cipher ?? "aes256-ctr",
        rounds: opts.rounds ?? 16,
      })
    : utils.generateKeyPairSync("ed25519");

/** True when ssh2 can use the pair as generated (see the file comment). */
export function isUsableEd25519Pair(pair: Ed25519KeyPair, passphrase?: string): boolean {
  const [type, b64] = pair.public.split(" ");
  if (type !== "ssh-ed25519" || !b64) return false;
  if (Buffer.from(b64, "base64").length !== ED25519_BLOB_LENGTH) return false;
  let parsed: ReturnType<typeof utils.parseKey>;
  try {
    parsed = utils.parseKey(pair.private, passphrase);
  } catch {
    return false;
  }
  return !(parsed instanceof Error) && !Array.isArray(parsed);
}

/**
 * An ed25519 key pair ssh2 can parse. Retries a malformed one up to `MAX_ATTEMPTS`
 * times (each attempt fails with p ~ 1/256, so the bound is never reached by chance)
 * and throws if every attempt was bad, rather than returning a key that fails later.
 */
export function ed25519KeyPair(opts?: Ed25519KeyOptions, generate: Ed25519Generator = ssh2Generator): Ed25519KeyPair {
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const pair = generate(opts);
    if (isUsableEd25519Pair(pair, opts?.passphrase)) return pair;
  }
  throw new Error(`ed25519KeyPair: ${MAX_ATTEMPTS} generated keys in a row were unusable by ssh2`);
}
