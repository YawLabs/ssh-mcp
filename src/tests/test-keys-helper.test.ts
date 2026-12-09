import { Server, utils } from "ssh2";
import { describe, expect, it } from "vitest";
import { type Ed25519KeyPair, ed25519KeyPair, isUsableEd25519Pair } from "./helpers/keys.js";

// The helper exists because ssh2's own ed25519 generator emits a key ssh2 cannot parse
// about 1 time in 256 (see helpers/keys.ts). These pin both halves: a genuinely
// malformed key from ssh2 is detected and retried past, and the helper never hands one out.

/** A real malformed pair straight from ssh2: generate until one comes out bad. */
function genuinelyMalformedPair(): Ed25519KeyPair {
  // P(no bad key in 20000) = (255/256)^20000 ~ 1e-34.
  for (let i = 0; i < 20000; i++) {
    const pair = utils.generateKeyPairSync("ed25519");
    if (Buffer.from(pair.public.split(" ")[1], "base64").length !== 51) return pair;
  }
  throw new Error("ssh2 produced no malformed ed25519 key in 20000 tries");
}

describe("ed25519KeyPair", () => {
  const bad = genuinelyMalformedPair();

  it("the malformed pair ssh2 emits is one ssh2 itself refuses", () => {
    expect(utils.parseKey(bad.private)).toBeInstanceOf(Error);
    expect(() => new Server({ hostKeys: [bad.private] })).toThrow(/Cannot parse privateKey/);
    expect(isUsableEd25519Pair(bad)).toBe(false);
  });

  it("retries past malformed keys and returns the first usable one", () => {
    const good = ed25519KeyPair();
    const script = [bad, bad, good];
    let calls = 0;
    const pair = ed25519KeyPair(undefined, () => script[calls++]);
    expect(calls).toBe(3);
    expect(pair).toBe(good);
  });

  it("throws rather than return a bad key when every attempt is malformed", () => {
    let calls = 0;
    expect(() =>
      ed25519KeyPair(undefined, () => {
        calls++;
        return bad;
      }),
    ).toThrow(/unusable by ssh2/);
    expect(calls).toBe(32);
  });

  it("rejects a pair whose private half does not parse even with a 51-byte public blob", () => {
    const good = ed25519KeyPair();
    expect(isUsableEd25519Pair({ public: good.public, private: "garbage" })).toBe(false);
  });

  it("validates an encrypted key with its passphrase", () => {
    const enc = ed25519KeyPair({ passphrase: "pw", cipher: "aes256-cbc", rounds: 16 });
    expect(enc.private).toContain("BEGIN OPENSSH PRIVATE KEY");
    // Without the passphrase ssh2 refuses it; with it, it parses.
    expect(utils.parseKey(enc.private)).toBeInstanceOf(Error);
    expect(utils.parseKey(enc.private, "pw")).not.toBeInstanceOf(Error);
  });

  it("3000 generations through the helper: every key is usable by ssh2", () => {
    let failures = 0;
    for (let i = 0; i < 3000; i++) {
      const { private: priv, public: pub } = ed25519KeyPair();
      if (utils.parseKey(priv) instanceof Error) failures++;
      if (Buffer.from(pub.split(" ")[1], "base64").length !== 51) failures++;
    }
    expect(failures).toBe(0);
  });
});
