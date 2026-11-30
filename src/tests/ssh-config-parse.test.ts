import { describe, expect, it } from "vitest";
import { parseSshConfigOutput } from "../ssh-config.js";

describe("parseSshConfigOutput", () => {
  it("parses lowercase `ssh -G` output, CRLF included, collecting every identityfile", () => {
    const out =
      "host web\r\nhostname 10.0.0.5\r\nuser deploy\r\nidentityfile ~/.ssh/id_ed25519\r\nidentityfile ~/.ssh/id_rsa\r\n";
    const { all, identityFiles } = parseSshConfigOutput(out);
    expect(all.hostname).toBe("10.0.0.5");
    expect(all.user).toBe("deploy");
    expect(identityFiles).toEqual(["~/.ssh/id_ed25519", "~/.ssh/id_rsa"]);
  });

  it("folds mixed-case keywords, as `sshd -G` prints them since OpenSSH 10.4", () => {
    // ssh_config keywords are case-insensitive; a client printing them mixed
    // case must not lose the identity files or the resolved HostName.
    const out = "Host web\nHostName 10.0.0.5\nUser deploy\nProxyJump bastion\nIdentityFile ~/.ssh/id_ed25519\n";
    const { all, identityFiles } = parseSshConfigOutput(out);
    expect(all.hostname).toBe("10.0.0.5");
    expect(all.user).toBe("deploy");
    expect(all.proxyjump).toBe("bastion");
    expect(all.HostName).toBeUndefined();
    expect(identityFiles).toEqual(["~/.ssh/id_ed25519"]);
  });

  it("keeps values verbatim (only the keyword is folded)", () => {
    const { all } = parseSshConfigOutput("HostName Web.Example.COM\nUser Deploy\n");
    expect(all.hostname).toBe("Web.Example.COM");
    expect(all.user).toBe("Deploy");
  });
});
