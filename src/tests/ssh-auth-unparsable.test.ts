import { execFileSync } from "node:child_process";
import { createHash, createHmac, generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { utils } from "ssh2";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// ---------------------------------------------------------------------------
// What this suite pins
//
// The identity walk in resolveConfig (ssh.ts) used to pass over a candidate only when
// it carried no private-key armor at all, or -- with an agent configured -- when it
// looked passphrase-encrypted. Everything else that WORE key armor was loaded. But
// ssh2 parses `privateKey` synchronously inside Client.connect() and throws "Cannot
// parse privateKey" on a format it does not support, so one such file at the head of
// the identity list killed every connection the agent alone would have completed.
// The reachable case is a YubiKey user: `id_ed25519_sk` (a FIDO key in an ordinary
// openssh-key-v1 container) sorts ahead of the plain key, and ssh2 has no parser
// for sk-* types.
//
// With an agent configured the walk now trial-parses each candidate with ssh2's own
// parser and skips one it cannot use. With NO agent nothing changes: the first key-
// shaped file is still loaded so that ssh2's own error is what the user sees.
//
// Every unparsable fixture is checked against `utils.parseKey` directly first, so a
// future ssh2 that learns one of these formats fails the PREMISE test loudly instead
// of silently turning a skip assertion into a wrong one.
// ---------------------------------------------------------------------------

const stubs = vi.hoisted(() => ({
  home: "",
  /** `ssh -G <host>` script. */
  sshConfigLines: [] as string[],
}));

vi.mock("node:os", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:os")>();
  return { ...actual, homedir: () => stubs.home };
});

vi.mock("../diagnose.js", async (importOriginal) => {
  const { withRunArgsAsync } = await import("./helpers/exec-file-from-sync.js");
  const actual = await importOriginal<typeof import("../diagnose.js")>();
  return withRunArgsAsync({
    ...actual,
    runArgs: (cmd: string, args: string[]) => {
      if (cmd === "ssh" && args[0] === "-G") return { stdout: stubs.sshConfigLines.join("\n"), ok: true };
      return { stdout: "", ok: false };
    },
  });
});

// ---------------------------------------------------------------- wire-format helpers

function u32(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
}
/** SSH `string`: uint32 length + bytes. */
function sshString(v: string | Buffer): Buffer {
  const b = typeof v === "string" ? Buffer.from(v, "latin1") : v;
  return Buffer.concat([u32(b.length), b]);
}
/** SSH `mpint` from an unsigned big-endian magnitude (JWK base64url). */
function mpint(b64url: string): Buffer {
  let b = Buffer.from(b64url, "base64url");
  while (b.length > 1 && b[0] === 0) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return sshString(b);
}
function wrap64(b64: string): string {
  return (b64.match(/.{1,64}/g) ?? []).join("\n");
}

/**
 * An UNENCRYPTED openssh-key-v1 container holding one FIDO security key, laid out the
 * way OpenSSH's sshkey_private_serialize writes it (PROTOCOL.key, PROTOCOL.u2f).
 * Built by hand because ssh-keygen needs a physical authenticator to mint one.
 */
function openSshSkContainer(type: "sk-ssh-ed25519@openssh.com" | "sk-ecdsa-sha2-nistp256@openssh.com"): string {
  const application = "ssh:";
  const keyFields =
    type === "sk-ssh-ed25519@openssh.com"
      ? [sshString(randomBytes(32))]
      : [sshString("nistp256"), sshString(Buffer.concat([Buffer.from([4]), randomBytes(64)]))];
  const publicBlob = Buffer.concat([sshString(type), ...keyFields, sshString(application)]);
  const checkint = randomBytes(4);
  let priv = Buffer.concat([
    checkint,
    checkint,
    sshString(type),
    ...keyFields,
    sshString(application),
    Buffer.from([0x01]), // flags: user presence required
    sshString(randomBytes(64)), // key handle
    sshString(""), // reserved
    sshString("yubikey@fixture"),
  ]);
  const pad: number[] = [];
  for (let i = 1; (priv.length + pad.length) % 8 !== 0; i++) pad.push(i);
  priv = Buffer.concat([priv, Buffer.from(pad)]);
  const container = Buffer.concat([
    Buffer.from("openssh-key-v1\0", "latin1"),
    sshString("none"),
    sshString("none"),
    sshString(""),
    u32(1),
    sshString(publicBlob),
    sshString(priv),
  ]);
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${wrap64(container.toString("base64"))}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

/** A VALID PuTTY v2 RSA key (MAC and all), so the positive control is real. */
function validPpkV2Rsa(): string {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = privateKey.export({ format: "jwk" }) as Record<string, string>;
  const type = "ssh-rsa";
  const encryption = "none";
  const comment = "ppk-fixture";
  const pub = Buffer.concat([sshString(type), mpint(jwk.e), mpint(jwk.n)]);
  const priv = Buffer.concat([mpint(jwk.d), mpint(jwk.p), mpint(jwk.q), mpint(jwk.qi)]);
  const macData = Buffer.concat([
    sshString(type),
    sshString(encryption),
    sshString(comment),
    sshString(pub),
    sshString(priv),
  ]);
  const macKey = createHash("sha1").update("putty-private-key-file-mac-key").digest();
  const mac = createHmac("sha1", macKey).update(macData).digest("hex");
  const pubLines = wrap64(pub.toString("base64")).split("\n");
  const privLines = wrap64(priv.toString("base64")).split("\n");
  return [
    `PuTTY-User-Key-File-2: ${type}`,
    `Encryption: ${encryption}`,
    `Comment: ${comment}`,
    `Public-Lines: ${pubLines.length}`,
    ...pubLines,
    `Private-Lines: ${privLines.length}`,
    ...privLines,
    `Private-MAC: ${mac}`,
    "",
  ].join("\n");
}

/** Plausible PuTTY v3 text. ssh2 only knows v2, so the body need not be valid. */
const PPK_V3 = [
  "PuTTY-User-Key-File-3: ssh-ed25519",
  "Encryption: none",
  "Comment: ppk3-fixture",
  "Public-Lines: 2",
  "AAAAC3NzaC1lZDI1NTE5AAAAIK3m8Yk2bWgYxXo1cN0v7b4Qe7l4vYyqk0mXr8m6Hc1d",
  "",
  "Private-Lines: 1",
  "AAAAIFx9y3n6m0sQwZ3l8xU7l6c2kq5bJ0cY0rX7oPq0dF8a",
  "Private-MAC: 3f1c2a9d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f",
  "",
].join("\n");

/** PuTTY v2 with a non-RSA/DSS algorithm: ssh2's v2 parser matches only ssh-rsa|ssh-dss. */
const PPK_V2_ED25519 = PPK_V3.replace("PuTTY-User-Key-File-3", "PuTTY-User-Key-File-2");

/** Encrypted PuTTY v2 header: ssh2 returns "no passphrase given" before touching the body. */
const PPK_V2_ENCRYPTED = [
  "PuTTY-User-Key-File-2: ssh-rsa",
  "Encryption: aes256-cbc",
  "Comment: ppk-enc-fixture",
  "Public-Lines: 1",
  "AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7",
  "Private-Lines: 1",
  "AAAAgQCx",
  "Private-MAC: 00112233445566778899aabbccddeeff00112233",
  "",
].join("\n");

// ---------------------------------------------------------------- fixtures

const FIXTURE_ROOT = mkdtempSync(join(tmpdir(), "ssh-mcp-auth-unparsable-"));
const KEYS = join(FIXTURE_ROOT, "keys");
const FAKE_HOME = join(FIXTURE_ROOT, "home");
mkdirSync(KEYS, { recursive: true });
mkdirSync(join(FAKE_HOME, ".ssh"), { recursive: true });
stubs.home = FAKE_HOME;
afterAll(() => rmSync(FIXTURE_ROOT, { recursive: true, force: true }));

function fixture(name: string, content: string): string {
  const path = join(KEYS, name);
  writeFileSync(path, content);
  return path;
}

/**
 * The usable fallback: a real ssh-keygen ed25519 key, ciphername "none". Generated inside
 * a try: an unguarded module-level spawn turned a box without ssh-keygen (a minimal CI
 * container) into an opaque file-level ENOENT. Now the premise test below fails with the
 * reason, and the tests that need the key are skipped.
 */
const GOOD_KEY = join(KEYS, "id_ed25519");
let keygenError: string | null = null;
try {
  execFileSync("ssh-keygen", ["-t", "ed25519", "-N", "", "-C", "", "-f", GOOD_KEY, "-q"], { stdio: "ignore" });
} catch (e) {
  keygenError = e instanceof Error ? e.message : String(e);
}
const hasGoodKey = keygenError === null;

const pkcs8 = (type: "ed25519" | "rsa") =>
  (type === "rsa"
    ? generateKeyPairSync("rsa", { modulusLength: 2048 })
    : generateKeyPairSync("ed25519")
  ).privateKey.export({ type: "pkcs8", format: "pem" }) as string;

const UNPARSABLE: Record<string, string> = {
  "FIDO sk-ssh-ed25519 (openssh-key-v1)": fixture("id_ed25519_sk", openSshSkContainer("sk-ssh-ed25519@openssh.com")),
  "FIDO sk-ecdsa-sha2-nistp256 (openssh-key-v1)": fixture(
    "id_ecdsa_sk",
    openSshSkContainer("sk-ecdsa-sha2-nistp256@openssh.com"),
  ),
  "PuTTY v3": fixture("ppk3.ppk", PPK_V3),
  "PuTTY v2, ssh-ed25519": fixture("ppk2_ed25519.ppk", PPK_V2_ED25519),
  "PuTTY v2, Encryption: aes256-cbc": fixture("ppk2_enc.ppk", PPK_V2_ENCRYPTED),
  "PKCS#8 ed25519 (BEGIN PRIVATE KEY)": fixture("pkcs8_ed25519.pem", pkcs8("ed25519")),
  "PKCS#8 rsa (BEGIN PRIVATE KEY)": fixture("pkcs8_rsa.pem", pkcs8("rsa")),
};

const PARSABLE: Record<string, string> = {
  "PuTTY v2 ssh-rsa, valid MAC": fixture("ppk2_rsa.ppk", validPpkV2Rsa()),
  "PKCS#1 rsa (BEGIN RSA PRIVATE KEY)": fixture(
    "pkcs1_rsa.pem",
    generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs1", format: "pem" }) as string,
  ),
};

const { clearSshConfigCache, resolveConfig } = await import("../ssh.js");

// ---------------------------------------------------------------- environment control

const realPlatform = process.platform;
const realAuthSock = process.env.SSH_AUTH_SOCK;
const FAKE_SOCK = "/tmp/ssh-mcp-unparsable-agent.sock";
const HOST = "unparsable-fixture.test";

beforeEach(() => {
  clearSshConfigCache();
  Object.defineProperty(process, "platform", { value: "linux", configurable: true });
  delete process.env.SSH_AUTH_SOCK;
});

afterEach(() => {
  Object.defineProperty(process, "platform", { value: realPlatform, configurable: true });
  if (realAuthSock === undefined) delete process.env.SSH_AUTH_SOCK;
  else process.env.SSH_AUTH_SOCK = realAuthSock;
});

/** What the walk offers for this identityfile list, with or without an agent. */
function offered(paths: string[], opts: { agent: boolean }): { key: unknown; keyFile: string | undefined } {
  clearSshConfigCache();
  stubs.sshConfigLines = [`hostname ${HOST}`, "user u", "port 22", ...paths.map((p) => `identityfile ${p}`)];
  if (opts.agent) process.env.SSH_AUTH_SOCK = FAKE_SOCK;
  else delete process.env.SSH_AUTH_SOCK;
  const { connectConfig, auth } = resolveConfig({ host: HOST });
  expect(connectConfig.agent).toBe(opts.agent ? FAKE_SOCK : undefined);
  return { key: connectConfig.privateKey, keyFile: auth?.keyFile };
}

// ---------------------------------------------------------------- tests

describe("premise: what ssh2's own parser accepts", () => {
  it.each(Object.entries(UNPARSABLE))("ssh2 REJECTS %s", (_label, path) => {
    expect(utils.parseKey(readFileSync(path))).toBeInstanceOf(Error);
  });

  it.each(Object.entries(PARSABLE))("ssh2 ACCEPTS %s", (_label, path) => {
    const parsed = utils.parseKey(readFileSync(path));
    expect(parsed).not.toBeInstanceOf(Error);
  });

  it("ssh2 accepts the ssh-keygen fallback key (needs a real ssh-keygen on PATH)", () => {
    expect(keygenError, "ssh-keygen could not generate the fallback key").toBeNull();
    expect(utils.parseKey(readFileSync(GOOD_KEY))).not.toBeInstanceOf(Error);
  });

  it("the FIDO rejection is the unsupported-type one, not a malformed container", () => {
    // Pins that the hand-built container is well-formed: ssh2 got as far as the key type.
    const err = utils.parseKey(readFileSync(UNPARSABLE["FIDO sk-ssh-ed25519 (openssh-key-v1)"])) as Error;
    expect(err.message).toMatch(/Unsupported OpenSSH private key type: sk-ssh-ed25519@openssh\.com/);
  });
});

describe("resolveConfig identity walk -- a key ssh2 cannot parse", () => {
  it.runIf(hasGoodKey).each(Object.entries(UNPARSABLE))(
    "with an agent, skips %s and offers the key behind it",
    (_label, path) => {
      const { key, keyFile } = offered([path, GOOD_KEY], { agent: true });
      expect(keyFile).toBe(GOOD_KEY);
      expect(key).toEqual(readFileSync(GOOD_KEY));
    },
  );

  it.runIf(hasGoodKey).each(Object.entries(UNPARSABLE))(
    "with NO agent, still loads %s (ssh2's error is the one shown)",
    (_label, path) => {
      const { key, keyFile } = offered([path, GOOD_KEY], { agent: false });
      expect(keyFile).toBe(path);
      expect(key).toEqual(readFileSync(path));
    },
  );

  it("with an agent and ONLY unparsable candidates, the agent is offered alone", () => {
    const { key, keyFile } = offered(Object.values(UNPARSABLE), { agent: true });
    expect(key).toBeUndefined();
    expect(keyFile).toBeUndefined();
  });

  it.runIf(hasGoodKey).each(Object.entries(PARSABLE))("with an agent, does NOT skip a parsable %s", (_label, path) => {
    const { key, keyFile } = offered([path, GOOD_KEY], { agent: true });
    expect(keyFile).toBe(path);
    expect(key).toEqual(readFileSync(path));
  });
});
