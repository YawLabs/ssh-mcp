import { createHash } from "node:crypto";

// Pure parser for `ssh -G <host>` output. Two callers wrap this:
//   - resolveFromSshConfig in ssh.ts (uses identityFiles + a few fields for ConnectConfig)
//   - configLookup in diagnose.ts, re-exported by env.ts (exposes the full keymap as a
//     tool result, and feeds resolveScanTarget)
//
// Both walked the same lines and split on the first space; this collapses that
// duplication into one place. Consumer-specific filters (e.g. dropping
// `proxyjump=none`, `proxycommand=none` to undefined) stay AT THE CALL SITES so
// this helper has no opinion about which keys matter.
//
// `ssh -G` prints ONE LINE PER VALUE for the keywords that accumulate. Measured on
// OpenSSH_10.6p2 (MSYS) and OpenSSH_for_Windows_9.5p2: identityfile, certificatefile,
// localforward, remoteforward, dynamicforward, sendenv and setenv repeat, while
// canonicaldomains, permitremoteopen, userknownhostsfile, globalknownhostsfile and
// channeltimeout print one space-separated line. With no config, identityfile is the
// only keyword either build repeats. `all` keeps one value per keyword (the last line,
// as it always has) for the consumers that read single-valued keys; `multi` keeps
// every value of every keyword, in ssh's order and keyword first-appearance order.
/** The keywords `ssh -G` prints once per value (see above); one line each, never a list. */
export const REPEATABLE_SSH_KEYWORDS: ReadonlySet<string> = new Set([
  "identityfile",
  "certificatefile",
  "localforward",
  "remoteforward",
  "dynamicforward",
  "sendenv",
  "setenv",
]);

// The ssh_config(5) spelling of every keyword `ssh -G` prints, for DISPLAY only: the
// parser keys stay lowercase. The list is every keyword printed by OpenSSH_10.6p2 (MSYS)
// and OpenSSH_for_Windows_9.5p2 for an empty config plus the ones printed only when set
// (pinned in ssh-config-names.test.ts), then a few documented keywords those builds lack
// (RefuseConnection, 10.0+) and the GSSAPI key-exchange set distro builds print. The
// case comes from the ssh_config(5) headings, not a CamelCase guess: CASignatureAlgorithms,
// CanonicalizePermittedCNAMEs, EnableSSHKeysign, Hostname, IPQoS, MACs, ProxyUseFdpass,
// TCPKeepAlive, VerifyHostKeyDNS, XAuthLocation.
const CANONICAL_SSH_KEYWORDS: readonly string[] = [
  "AddKeysToAgent",
  "AddressFamily",
  "BatchMode",
  "BindAddress",
  "BindInterface",
  "CanonicalDomains",
  "CanonicalizeFallbackLocal",
  "CanonicalizeHostname",
  "CanonicalizeMaxDots",
  "CanonicalizePermittedCNAMEs",
  "CASignatureAlgorithms",
  "CertificateFile",
  "ChannelTimeout",
  "CheckHostIP",
  "Ciphers",
  "ClearAllForwardings",
  "Compression",
  "ConnectionAttempts",
  "ConnectTimeout",
  "ControlMaster",
  "ControlPath",
  "ControlPersist",
  "DynamicForward",
  "EnableEscapeCommandline",
  "EnableSSHKeysign",
  "EscapeChar",
  "ExitOnForwardFailure",
  "FingerprintHash",
  "ForkAfterAuthentication",
  "ForwardAgent",
  "ForwardX11",
  "ForwardX11Timeout",
  "ForwardX11Trusted",
  "GatewayPorts",
  "GlobalKnownHostsFile",
  "GSSAPIAuthentication",
  "GSSAPIClientIdentity",
  "GSSAPIDelegateCredentials",
  "GSSAPIKexAlgorithms",
  "GSSAPIKeyExchange",
  "GSSAPIRenewalForcesRekey",
  "GSSAPIServerIdentity",
  "GSSAPITrustDns",
  "HashKnownHosts",
  "Host",
  "HostbasedAcceptedAlgorithms",
  "HostbasedAuthentication",
  "HostKeyAlgorithms",
  "HostKeyAlias",
  "Hostname",
  "IdentitiesOnly",
  "IdentityAgent",
  "IdentityFile",
  "IgnoreUnknown",
  "IPQoS",
  "KbdInteractiveAuthentication",
  "KbdInteractiveDevices",
  "KexAlgorithms",
  "KnownHostsCommand",
  "LocalCommand",
  "LocalForward",
  "LogLevel",
  "LogVerbose",
  "MACs",
  "NoHostAuthenticationForLocalhost",
  "NumberOfPasswordPrompts",
  "ObscureKeystrokeTiming",
  "PasswordAuthentication",
  "PermitLocalCommand",
  "PermitRemoteOpen",
  "PKCS11Provider",
  "Port",
  "PreferredAuthentications",
  "ProxyCommand",
  "ProxyJump",
  "ProxyUseFdpass",
  "PubkeyAcceptedAlgorithms",
  "PubkeyAuthentication",
  "RefuseConnection",
  "RekeyLimit",
  "RemoteCommand",
  "RemoteForward",
  "RequestTTY",
  "RequiredRSASize",
  "RevokedHostKeys",
  "SecurityKeyProvider",
  "SendEnv",
  "ServerAliveCountMax",
  "ServerAliveInterval",
  "SessionType",
  "SetEnv",
  "StdinNull",
  "StreamLocalBindMask",
  "StreamLocalBindUnlink",
  "StrictHostKeyChecking",
  "SyslogFacility",
  "Tag",
  "TCPKeepAlive",
  "Tunnel",
  "TunnelDevice",
  "UpdateHostKeys",
  "User",
  "UserKnownHostsFile",
  "VerifyHostKeyDNS",
  "VisualHostKey",
  "WarnWeakCrypto",
  "XAuthLocation",
];

/** lowercase keyword -> its ssh_config(5) spelling. A Map, so `constructor` is not a hit. */
export const SSH_KEYWORD_CANONICAL: ReadonlyMap<string, string> = new Map(
  CANONICAL_SSH_KEYWORDS.map((k) => [k.toLowerCase(), k]),
);

/**
 * The ssh_config(5) spelling of a keyword as `ssh -G` printed it (any case), for
 * display. A keyword not in the table is returned exactly as given -- no guessing.
 */
export function canonicalSshKeyword(keyword: string): string {
  return SSH_KEYWORD_CANONICAL.get(keyword.toLowerCase()) ?? keyword;
}

export function parseSshConfigOutput(stdout: string): {
  /** keyword -> value, last line wins. identityfile is NOT here (see identityFiles). */
  all: Record<string, string>;
  /** Every identityfile line, in ssh's order (the order resolveConfig walks keys in). */
  identityFiles: string[];
  /** keyword -> every value it was printed with, in ssh's order. identityfile included. */
  multi: Record<string, string[]>;
} {
  const all: Record<string, string> = {};
  const identityFiles: string[] = [];
  // Null prototype: a keyword is data, so `__proto__` / `constructor` must not reach
  // Object.prototype or read back an inherited member.
  const multi: Record<string, string[]> = Object.create(null);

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
      const seen = multi[key];
      if (seen) seen.push(value);
      else multi[key] = [value];
      if (key === "identityfile") {
        identityFiles.push(value);
      } else {
        all[key] = value;
      }
    }
  }

  return { all, identityFiles, multi };
}

/** The values `expandSshTokens` substitutes. Each field names its OpenSSH token. */
export interface SshTokenContext {
  /** %d: the local user's home directory. */
  home: string;
  /** %u: the local user name. */
  localUser: string;
  /** %l: the full local hostname (gethostname()); %L is it up to the first dot. */
  localHost: string;
  /** %i: the local uid. */
  uid: string;
  /** %h: the resolved remote HostName. */
  host: string;
  /** %n: the host exactly as the caller gave it. */
  originalHost: string;
  /** %p: the remote port. */
  port: number | string;
  /** %r: the remote user. */
  remoteUser: string;
  /** %k: HostKeyAlias; absent means %k falls back to %n, as OpenSSH does. */
  hostKeyAlias?: string;
  /** %j: the host of the LAST ProxyJump hop (no user, no port); absent means "". */
  jumpHost?: string;
  /** ${VAR} source. Defaults to process.env. */
  env?: Record<string, string | undefined>;
}

/** Narrows `expandSshTokens` to one directive's rules. Omitted: IdentityFile's. */
export interface SshTokenOptions {
  /**
   * The token letters this directive accepts (`%` for `%%` included); any other
   * token makes the expansion fail (null). Omitted: every token listed below.
   */
  tokens?: string;
  /** Expand `${VAR}`. Default true; false leaves it in the output verbatim. */
  envVars?: boolean;
  /**
   * Vets each substituted token value (never `%%`); false fails the expansion. Lets a
   * caller refuse a value that is unsafe where the result is going (a shell).
   */
  checkValue?: (token: string, value: string) => boolean;
}

/**
 * The tokens OpenSSH expands in ProxyCommand: sshconnect.c expand_proxy_command
 * passes %h %k %n %p %r (plus %%) and nothing else. Measured on OpenSSH 10.6p2:
 * %C, %d, %j, %u fail with "unknown key", and `${VAR}` is NOT expanded by ssh (an
 * unset one is not an error) -- the shell that runs the command sees it as written.
 */
export const PROXY_COMMAND_TOKENS = "%hknpr";

/**
 * Expand OpenSSH's percent tokens and `${VAR}` references the way ssh_config(5)
 * defines them for IdentityFile and IdentityAgent: %% %C %d %h %i %j %k %L %l %n %p
 * %r %u. `ssh -G` prints IdentityFile verbatim (measured on OpenSSH 10.6p2 and
 * OpenSSH_for_Windows 9.5p2), so without this a per-host `~/.ssh/%h_%r_key` was
 * read literally, failed, and was silently skipped.
 *
 * %C is the hex SHA-1 of %l%h%p%r%j, concatenated with no separator. That is
 * ssh.c's ssh_connection_hash, and the vectors in ssh-config-tokens.test.ts are the
 * hashes those two ssh builds printed for a ControlPath of %C, %j included (an empty
 * %j when there is no ProxyJump, so the pre-%j hash is the same for those hosts).
 *
 * Returns null where OpenSSH reports an error -- an unknown token (including %T,
 * which is valid only for LocalCommand), a trailing lone %, an unset ${VAR} or an
 * unterminated `${` -- so the caller skips the candidate, as it does an unreadable
 * file, instead of throwing. A `$` not followed by `{` is literal. Tilde expansion
 * is the caller's: OpenSSH applies it BEFORE the tokens (ssh.c load_public_identity_files), so a
 * `~` produced by a token or a variable is never a home reference.
 */
export function expandSshTokens(input: string, ctx: SshTokenContext, options: SshTokenOptions = {}): string | null {
  const env = ctx.env ?? process.env;
  const jump = ctx.jumpHost ?? "";
  const allowed = options.tokens;
  const expandEnv = options.envVars ?? true;
  const token = (c: string): string | null => {
    // A directive whose own token set is narrower (ProxyCommand) refuses the rest,
    // as ssh does: `ProxyCommand nc %C` is "unknown key %C", not a hash.
    if (allowed !== undefined && !allowed.includes(c)) return null;
    const value = rawToken(c);
    if (value === null || c === "%" || !options.checkValue) return value;
    return options.checkValue(c, value) ? value : null;
  };
  const rawToken = (c: string): string | null => {
    switch (c) {
      case "%":
        return "%";
      case "C":
        return createHash("sha1")
          .update(`${ctx.localHost}${ctx.host}${ctx.port}${ctx.remoteUser}${jump}`)
          .digest("hex");
      case "d":
        return ctx.home;
      case "h":
        return ctx.host;
      case "i":
        return ctx.uid;
      case "j":
        return jump;
      case "k":
        return ctx.hostKeyAlias || ctx.originalHost;
      case "L": {
        const dot = ctx.localHost.indexOf(".");
        return dot === -1 ? ctx.localHost : ctx.localHost.slice(0, dot);
      }
      case "l":
        return ctx.localHost;
      case "n":
        return ctx.originalHost;
      case "p":
        return String(ctx.port);
      case "r":
        return ctx.remoteUser;
      case "u":
        return ctx.localUser;
      default:
        return null;
    }
  };

  // One left-to-right pass, so a substituted value is never re-scanned: a HostName
  // or a variable holding a `%` stays literal, as in OpenSSH.
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    if (c === "%") {
      if (i + 1 >= input.length) return null;
      const value = token(input[i + 1]);
      if (value === null) return null;
      out += value;
      i++;
    } else if (expandEnv && c === "$" && input[i + 1] === "{") {
      const close = input.indexOf("}", i + 2);
      if (close === -1) return null;
      const value = env[input.slice(i + 2, close)];
      if (value === undefined) return null;
      out += value;
      i = close;
    } else {
      out += c;
    }
  }
  return out;
}
