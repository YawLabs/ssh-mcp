import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// The release-script tests build throwaway git repos and run git in them, both
// directly and through the release.sh helpers in bash. Without this they ran
// under the developer's own ~/.gitconfig and the system config: a global
// core.hooksPath or init.templateDir hook, a pre-push hook, a credential
// helper or a url.*.insteadOf rewrite would run on every commit and push here
// and fail cases for reasons that have nothing to do with release.sh.
//
// GIT_CONFIG_GLOBAL points at an EMPTY FILE, not os.devNull: Git for Windows
// refuses `\\.\nul` ("unable to access '\\.\nul': Invalid argument").
// GIT_CONFIG_NOSYSTEM drops the system config, and GIT_TERMINAL_PROMPT=0 makes
// a stray credential prompt fail instead of hanging the case.
let emptyConfigDir: string | undefined;

export function isolatedGitEnv(): NodeJS.ProcessEnv {
  if (!emptyConfigDir) {
    emptyConfigDir = mkdtempSync(join(tmpdir(), "release-gitcfg-"));
    writeFileSync(join(emptyConfigDir, "gitconfig"), "");
    const dir = emptyConfigDir;
    process.once("exit", () => rmSync(dir, { recursive: true, force: true }));
  }
  return {
    ...process.env,
    GIT_CONFIG_GLOBAL: join(emptyConfigDir, "gitconfig"),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
  };
}
