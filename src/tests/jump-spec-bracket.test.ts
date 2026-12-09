import { describe, expect, it } from "vitest";
import { isValidSshHost } from "../diagnose.js";
import { parseJumpSpec } from "../ssh.js";

// parseJumpSpec keeps text it cannot parse as part of the host, so a typo fails loudly
// (isValidSshHost refuses the hop) instead of quietly dialing port 22. The bracketed-IPv6
// branch used to unbracket FIRST and then drop whatever followed the `]`: `[::1]junk`
// became a hop to ::1 on port 22. Not reachable from ssh_config today (`ssh -G` rejects
// such a ProxyJump), but parseJumpSpec is exported library API.
//
// A `:` suffix that is not a valid port (`[::1]:abc`) still unbrackets and drops it;
// ssh-hardening.test.ts pins that case.

describe("parseJumpSpec -- text after a bracketed host that is no port suffix", () => {
  it.each([["[::1]junk"], ["[2001:db8::1]2222"], ["jeff@[::1]x:22"]])(
    "keeps %s whole as the host, so the hop is refused instead of dialed on port 22",
    (spec) => {
      const [hop] = parseJumpSpec(spec);
      const host = spec.includes("@") ? spec.slice(spec.lastIndexOf("@") + 1) : spec;
      expect(hop.host).toBe(host);
      expect(hop.port).toBeUndefined();
      expect(isValidSshHost(hop.host)).toBe(false);
    },
  );

  it("still unbrackets a well-formed literal, with or without a port", () => {
    expect(parseJumpSpec("[2001:db8::1]:2222")).toEqual([{ host: "2001:db8::1", port: 2222 }]);
    expect(parseJumpSpec("jeff@[::1]")).toEqual([{ host: "::1", username: "jeff" }]);
  });
});
