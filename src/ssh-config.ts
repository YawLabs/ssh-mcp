// Pure parser for `ssh -G <host>` output. Two callers wrap this:
//   - resolveFromSshConfig in ssh.ts (uses identityFiles + a few fields for ConnectConfig)
//   - configLookup in env.ts (exposes the full keymap as a tool result)
//
// Both walked the same lines and split on the first space; this collapses that
// duplication into one place. Consumer-specific filters (e.g. dropping
// `proxyjump=none`, `proxycommand=none` to undefined) stay AT THE CALL SITES so
// this helper has no opinion about which keys matter.
export function parseSshConfigOutput(stdout: string): {
  all: Record<string, string>;
  identityFiles: string[];
} {
  const all: Record<string, string> = {};
  const identityFiles: string[] = [];

  // Split on CRLF or LF: Windows-native OpenSSH (ssh.exe) emits CRLF and runArgs
  // only trims the whole blob, so a plain split("\n") leaves a trailing \r on every
  // value -- corrupting identityfile paths (readFileSync then fails) and the
  // resolved hostname (poisons the pool key and the SNI host).
  for (const line of stdout.split(/\r?\n/)) {
    const spaceIdx = line.indexOf(" ");
    if (spaceIdx > 0) {
      // ssh_config keywords are case-insensitive, and every consumer looks keys
      // up in lowercase (`identityfile`, `hostname`, `proxyjump`). `ssh -G` has
      // always printed them lowercase -- still so on OpenSSH 10.6p1 -- but
      // OpenSSH 10.4 switched `sshd -G` to mixed case ("PubkeyAuthentication")
      // and 10.6 touched the case of `ssh -G` output too. Folding here means a
      // client that ever prints `IdentityFile` / `HostName` cannot silently drop
      // every identity file and the resolved HostName.
      const key = line.substring(0, spaceIdx).toLowerCase();
      const value = line.substring(spaceIdx + 1);
      if (key === "identityfile") {
        identityFiles.push(value);
      } else {
        all[key] = value;
      }
    }
  }

  return { all, identityFiles };
}
