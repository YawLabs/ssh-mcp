import { describe, expect, it } from "vitest";
import { parseSshConfigOutput } from "../ssh-config.js";

// `ssh -G` prints ONE LINE PER VALUE for the keywords that accumulate, and the parser
// used to keep only the last of them in `all` (identityfile excepted). Captured from a
// temp `-F` config setting several values of each multi-valued keyword (`ssh -G` does
// not connect), on both clients this server meets on Windows:
//   - MSYS OpenSSH_10.6p2, OpenSSL 4.1.0
//   - OpenSSH_for_Windows_9.5p2 (C:/Windows/System32/OpenSSH/ssh.exe; it rejects
//     ChannelTimeout, so that line is absent from its capture)
// The config:
//   IdentityFile ~/.ssh/id_a / id_b / id_c      CertificateFile ~/.ssh/cert_a / cert_b
//   LocalForward 8080 localhost:80 / 8443 localhost:443
//   RemoteForward 9090 localhost:90 / 9191 localhost:91
//   DynamicForward 1080 / 1081                  SendEnv LANG LC_* + SendEnv FOO
//   SetEnv A=1 B=2 + SetEnv C=3 (first SetEnv line wins: ssh drops C=3)
//   CanonicalDomains, PermitRemoteOpen, UserKnownHostsFile, GlobalKnownHostsFile and
//   ChannelTimeout with two values each -- these print as ONE space-separated line.
// With no config at all, identityfile is the only keyword either build repeats.
// Home paths below are anonymized; everything else is verbatim, in ssh's order.

const MSYS_10_6P2 = [
  "host mvtest",
  "user deploy",
  "hostname 10.9.9.9",
  "port 22",
  "xauthlocation /usr/X11R6/bin/xauth",
  "dynamicforward 1080",
  "dynamicforward 1081",
  "localforward 8080 [localhost]:80",
  "localforward 8443 [localhost]:443",
  "remoteforward 9090 [localhost]:90",
  "remoteforward 9191 [localhost]:91",
  "identityfile ~/.ssh/id_a",
  "identityfile ~/.ssh/id_b",
  "identityfile ~/.ssh/id_c",
  "canonicaldomains a.test b.test",
  "certificatefile ~/.ssh/cert_a",
  "certificatefile ~/.ssh/cert_b",
  "globalknownhostsfile /etc/kh1 /etc/kh2",
  "userknownhostsfile /c/Users/u/.ssh/kh1 /c/Users/u/.ssh/kh2",
  "revokedhostkeys none",
  "sendenv LANG",
  "sendenv LC_*",
  "sendenv FOO",
  "setenv A=1",
  "setenv B=2",
  "logverbose none",
  "channeltimeout session=1m global=2m",
  "permitremoteopen host1:22 host2:80",
  "canonicalizepermittedcnames *.a.test:*.b.test",
].join("\n");

const WINDOWS_9_5P2 = [
  "host mvtest",
  "user deploy",
  "hostname 10.9.9.9",
  "port 22",
  "xauthlocation /usr/X11R6/bin/xauth",
  "dynamicforward 1080",
  "dynamicforward 1081",
  "localforward 8080 [localhost]:80",
  "localforward 8443 [localhost]:443",
  "remoteforward 9090 [localhost]:90",
  "remoteforward 9191 [localhost]:91",
  "identityfile ~/.ssh/id_a",
  "identityfile ~/.ssh/id_b",
  "identityfile ~/.ssh/id_c",
  "canonicaldomains a.test b.test",
  "certificatefile ~/.ssh/cert_a",
  "certificatefile ~/.ssh/cert_b",
  "globalknownhostsfile /etc/kh1 /etc/kh2",
  "userknownhostsfile C:\\Users\\u/.ssh/kh1 C:\\Users\\u/.ssh/kh2",
  "sendenv LANG",
  "sendenv LC_*",
  "sendenv FOO",
  "setenv A=1",
  "setenv B=2",
  "logverbose none",
  "permitremoteopen host1:22 host2:80",
  // Verbatim: this build prints this one keyword in mixed case.
  "canonicalizePermittedcnames *.a.test:*.b.test",
].join("\r\n");

const REPEATED = {
  dynamicforward: ["1080", "1081"],
  localforward: ["8080 [localhost]:80", "8443 [localhost]:443"],
  remoteforward: ["9090 [localhost]:90", "9191 [localhost]:91"],
  identityfile: ["~/.ssh/id_a", "~/.ssh/id_b", "~/.ssh/id_c"],
  certificatefile: ["~/.ssh/cert_a", "~/.ssh/cert_b"],
  sendenv: ["LANG", "LC_*", "FOO"],
  setenv: ["A=1", "B=2"],
};

describe.each([
  ["MSYS OpenSSH_10.6p2", MSYS_10_6P2],
  ["OpenSSH_for_Windows_9.5p2 (CRLF)", WINDOWS_9_5P2],
])("parseSshConfigOutput on real `ssh -G` output: %s", (_name, out) => {
  it("keeps EVERY value of a repeated keyword, in ssh's order", () => {
    const { multi } = parseSshConfigOutput(out);
    for (const [key, values] of Object.entries(REPEATED)) {
      expect(multi[key], key).toEqual(values);
    }
  });

  it("keeps a space-separated list line as ONE value (it is not repeated)", () => {
    const { multi } = parseSshConfigOutput(out);
    expect(multi.canonicaldomains).toEqual(["a.test b.test"]);
    expect(multi.permitremoteopen).toEqual(["host1:22 host2:80"]);
    expect(multi.globalknownhostsfile).toEqual(["/etc/kh1 /etc/kh2"]);
    expect(multi.userknownhostsfile).toHaveLength(1);
    expect(multi.canonicalizepermittedcnames).toEqual(["*.a.test:*.b.test"]);
    expect(multi.hostname).toEqual(["10.9.9.9"]);
  });

  it("leaves `all` and `identityFiles` exactly as before (last-wins map, identityfile excluded)", () => {
    const { all, identityFiles } = parseSshConfigOutput(out);
    expect(identityFiles).toEqual(REPEATED.identityfile);
    expect(all.identityfile).toBeUndefined();
    expect(all.localforward).toBe("8443 [localhost]:443");
    expect(all.sendenv).toBe("FOO");
    expect(all.hostname).toBe("10.9.9.9");
  });

  it("lists keywords in first-appearance order, so a renderer follows ssh's order", () => {
    const keys = Object.keys(parseSshConfigOutput(out).multi);
    const order = ["dynamicforward", "localforward", "remoteforward", "identityfile", "certificatefile", "sendenv"];
    expect(order.map((k) => keys.indexOf(k))).toEqual([...order.map((k) => keys.indexOf(k))].sort((a, b) => a - b));
  });
});

describe("parseSshConfigOutput -- multi map edge cases", () => {
  it("is empty for empty output", () => {
    expect(parseSshConfigOutput("").multi).toEqual({});
  });

  it("is a null-prototype-safe map: a `constructor` / `__proto__` keyword is just data", () => {
    const { multi } = parseSshConfigOutput("constructor x\n__proto__ y\n");
    expect(multi.constructor).toEqual(["x"]);
    expect(Object.hasOwn(multi, "__proto__")).toBe(true);
  });
});
