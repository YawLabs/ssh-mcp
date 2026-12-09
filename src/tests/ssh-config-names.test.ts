import { describe, expect, it } from "vitest";
import { canonicalSshKeyword, parseSshConfigOutput } from "../ssh-config.js";

// Every keyword `ssh -G -F <config> localhost` printed, captured 2026-12-09 from
// OpenSSH_10.6p2 (MSYS) and OpenSSH_for_Windows_9.5p2 (System32), exactly as each
// build spelled it: once with an empty config, once with a config setting the
// keywords that print only when set (BindAddress ... Tag, ProxyCommand). Note the
// Windows build's own mixed-case `canonicalizePermittedcnames`. The right-hand side
// is the ssh_config(5) heading, written out here rather than derived from the table.
const CAPTURED: Array<[string, string]> = [
  ["addkeystoagent", "AddKeysToAgent"],
  ["addressfamily", "AddressFamily"],
  ["batchmode", "BatchMode"],
  ["bindaddress", "BindAddress"],
  ["bindinterface", "BindInterface"],
  ["canonicaldomains", "CanonicalDomains"],
  ["canonicalizefallbacklocal", "CanonicalizeFallbackLocal"],
  ["canonicalizehostname", "CanonicalizeHostname"],
  ["canonicalizemaxdots", "CanonicalizeMaxDots"],
  ["canonicalizepermittedcnames", "CanonicalizePermittedCNAMEs"],
  ["canonicalizePermittedcnames", "CanonicalizePermittedCNAMEs"],
  ["casignaturealgorithms", "CASignatureAlgorithms"],
  ["certificatefile", "CertificateFile"],
  ["channeltimeout", "ChannelTimeout"],
  ["checkhostip", "CheckHostIP"],
  ["ciphers", "Ciphers"],
  ["clearallforwardings", "ClearAllForwardings"],
  ["compression", "Compression"],
  ["connectionattempts", "ConnectionAttempts"],
  ["connecttimeout", "ConnectTimeout"],
  ["controlmaster", "ControlMaster"],
  ["controlpath", "ControlPath"],
  ["controlpersist", "ControlPersist"],
  ["dynamicforward", "DynamicForward"],
  ["enableescapecommandline", "EnableEscapeCommandline"],
  ["enablesshkeysign", "EnableSSHKeysign"],
  ["escapechar", "EscapeChar"],
  ["exitonforwardfailure", "ExitOnForwardFailure"],
  ["fingerprinthash", "FingerprintHash"],
  ["forkafterauthentication", "ForkAfterAuthentication"],
  ["forwardagent", "ForwardAgent"],
  ["forwardx11", "ForwardX11"],
  ["forwardx11timeout", "ForwardX11Timeout"],
  ["forwardx11trusted", "ForwardX11Trusted"],
  ["gatewayports", "GatewayPorts"],
  ["globalknownhostsfile", "GlobalKnownHostsFile"],
  ["gssapiauthentication", "GSSAPIAuthentication"],
  ["gssapidelegatecredentials", "GSSAPIDelegateCredentials"],
  ["hashknownhosts", "HashKnownHosts"],
  ["host", "Host"],
  ["hostbasedacceptedalgorithms", "HostbasedAcceptedAlgorithms"],
  ["hostbasedauthentication", "HostbasedAuthentication"],
  ["hostkeyalgorithms", "HostKeyAlgorithms"],
  ["hostkeyalias", "HostKeyAlias"],
  ["hostname", "Hostname"],
  ["identitiesonly", "IdentitiesOnly"],
  ["identityagent", "IdentityAgent"],
  ["identityfile", "IdentityFile"],
  ["ignoreunknown", "IgnoreUnknown"],
  ["ipqos", "IPQoS"],
  ["kbdinteractiveauthentication", "KbdInteractiveAuthentication"],
  ["kbdinteractivedevices", "KbdInteractiveDevices"],
  ["kexalgorithms", "KexAlgorithms"],
  ["knownhostscommand", "KnownHostsCommand"],
  ["localcommand", "LocalCommand"],
  ["localforward", "LocalForward"],
  ["loglevel", "LogLevel"],
  ["logverbose", "LogVerbose"],
  ["macs", "MACs"],
  ["nohostauthenticationforlocalhost", "NoHostAuthenticationForLocalhost"],
  ["numberofpasswordprompts", "NumberOfPasswordPrompts"],
  ["obscurekeystroketiming", "ObscureKeystrokeTiming"],
  ["passwordauthentication", "PasswordAuthentication"],
  ["permitlocalcommand", "PermitLocalCommand"],
  ["permitremoteopen", "PermitRemoteOpen"],
  ["pkcs11provider", "PKCS11Provider"],
  ["port", "Port"],
  ["preferredauthentications", "PreferredAuthentications"],
  ["proxycommand", "ProxyCommand"],
  ["proxyjump", "ProxyJump"],
  ["proxyusefdpass", "ProxyUseFdpass"],
  ["pubkeyacceptedalgorithms", "PubkeyAcceptedAlgorithms"],
  ["pubkeyauthentication", "PubkeyAuthentication"],
  ["rekeylimit", "RekeyLimit"],
  ["remotecommand", "RemoteCommand"],
  ["remoteforward", "RemoteForward"],
  ["requesttty", "RequestTTY"],
  ["requiredrsasize", "RequiredRSASize"],
  ["revokedhostkeys", "RevokedHostKeys"],
  ["securitykeyprovider", "SecurityKeyProvider"],
  ["sendenv", "SendEnv"],
  ["serveralivecountmax", "ServerAliveCountMax"],
  ["serveraliveinterval", "ServerAliveInterval"],
  ["sessiontype", "SessionType"],
  ["setenv", "SetEnv"],
  ["stdinnull", "StdinNull"],
  ["streamlocalbindmask", "StreamLocalBindMask"],
  ["streamlocalbindunlink", "StreamLocalBindUnlink"],
  ["stricthostkeychecking", "StrictHostKeyChecking"],
  ["syslogfacility", "SyslogFacility"],
  ["tag", "Tag"],
  ["tcpkeepalive", "TCPKeepAlive"],
  ["tunnel", "Tunnel"],
  ["tunneldevice", "TunnelDevice"],
  ["updatehostkeys", "UpdateHostKeys"],
  ["user", "User"],
  ["userknownhostsfile", "UserKnownHostsFile"],
  ["verifyhostkeydns", "VerifyHostKeyDNS"],
  ["visualhostkey", "VisualHostKey"],
  ["warnweakcrypto", "WarnWeakCrypto"],
  ["xauthlocation", "XAuthLocation"],
];

describe("canonicalSshKeyword -- ssh_config(5) spelling for an `ssh -G` keyword", () => {
  it.each(CAPTURED)("%s -> %s", (printed, canonical) => {
    expect(canonicalSshKeyword(printed)).toBe(canonical);
  });

  it("covers every keyword of the captured output after the parser folds it to lowercase", () => {
    const stdout = CAPTURED.map(([k]) => `${k} x`).join("\r\n");
    const { multi } = parseSshConfigOutput(stdout);
    const keys = Object.keys(multi);
    // 101 captured spellings; the Windows mixed-case one folds onto its lowercase twin.
    expect(keys).toHaveLength(100);
    for (const k of keys) expect(canonicalSshKeyword(k)).not.toBe(k);
  });

  it("passes an unknown keyword through exactly as ssh printed it (no guessing)", () => {
    expect(canonicalSshKeyword("futurekeyword")).toBe("futurekeyword");
    expect(canonicalSshKeyword("FutureKeyword")).toBe("FutureKeyword");
    expect(canonicalSshKeyword("")).toBe("");
  });

  it("does not read inherited Object members as table entries", () => {
    expect(canonicalSshKeyword("constructor")).toBe("constructor");
    expect(canonicalSshKeyword("__proto__")).toBe("__proto__");
    expect(canonicalSshKeyword("tostring")).toBe("tostring");
  });
});
