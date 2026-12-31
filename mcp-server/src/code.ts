/**
 * Which files of a project to send for a security review.
 *
 * The same file is in sdks/typescript/src/code.ts and sdks/mcp-server/src/code.ts:
 * two packages, no dependency between them (backend/tests/test_mcp_endpoint.py
 * keeps them the same).
 *
 * What git ignores is left out, and so are builds, libraries and every file
 * that holds secrets: those never leave this machine. When a project is too big,
 * the files that handle sign-in, money, data and admin work go first.
 */

import { execFile } from "node:child_process";
import { readdir, readFile, realpath, stat } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

export interface CodeFile {
  path: string;
  content: string;
}

export interface CollectedCode {
  files: CodeFile[];
  /** How many code files were not included because the project is too big. */
  skipped: number;
}

export const MAX_FILES = 400;
export const MAX_BYTES = 3_000_000;
const MAX_FILE_BYTES = 300_000;

const CODE =
  /\.(js|jsx|ts|tsx|mjs|cjs|vue|svelte|py|rb|go|php|java|kt|swift|dart|cs|rs|sql|rules|graphql|proto|sh|toml|ya?ml|json|tf|conf|html)$|(^|\/)(Dockerfile|Procfile|Gemfile)$/i;
const SKIP =
  /(^|\/)(node_modules|dist|build|\.next|out|coverage|vendor|\.git|\.venv|venv|__pycache__|\.netlify|\.vercel|__snapshots__)\/|\.min\.(js|css)$|(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|composer\.lock)$/i;
const SECRET =
  /(^|\/)(\.env[^/]*|\.npmrc|\.pypirc|\.netrc|[^/]*\.(pem|key|p12|pfx|jks|keystore|tfvars|tfstate)|id_(rsa|ed25519|ecdsa)[^/]*|credentials[^/]*|secrets?\.[^/]*|service-?account[^/]*\.json)$/i;
const FIRST =
  /auth|login|signin|session|token|passw|role|permission|policy|policies|rls|admin|pay|bill|stripe|checkout|refund|order|invoice|credit|coupon|webhook|api|route|server|middleware|user|account|tenant|upload|query|schema|migration|agent|llm|prompt|crypt|sign/i;
const LATER = /(^|\/)(tests?|__tests__|spec|e2e|docs?|examples?|stories|fixtures|locales?|i18n|public|assets)\/|\.(test|spec|stories)\./i;

async function listed(root: string): Promise<string[]> {
  try {
    const { stdout } = await promisify(execFile)(
      "git",
      ["-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
      { maxBuffer: 64 * 1024 * 1024 },
    );
    return stdout.split("\0").filter(Boolean);
  } catch {
    // Not a git repository, or no git: walk the folder.
  }
  const found: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    if (found.length > 50_000) return;
    for (const entry of await readdir(path.join(root, dir), { withFileTypes: true })) {
      const at = dir ? `${dir}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (!SKIP.test(`${at}/`)) await walk(at);
      } else if (entry.isFile()) found.push(at);
    }
  };
  await walk("");
  return found;
}

function rank(file: string): number {
  return (FIRST.test(file) ? 0 : 1) + (LATER.test(file) ? 2 : 0);
}

/** The code in `folder` that is worth reviewing, most important first. */
export async function collectCode(folder: string): Promise<CollectedCode> {
  const root = await realpath(folder);
  if (!(await stat(root)).isDirectory()) throw new Error(`${folder} is not a folder.`);
  const paths = (await listed(root))
    .filter((p) => CODE.test(p) && !SKIP.test(p) && !SECRET.test(p))
    .sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  const files: CodeFile[] = [];
  let bytes = 0;
  let skipped = 0;
  for (const p of paths) {
    try {
      // A link in the project must not reach a file outside it.
      const real = await realpath(path.join(root, p));
      if (!real.startsWith(root + path.sep) || SECRET.test(real)) continue;
      const { size } = await stat(real);
      if (size > MAX_FILE_BYTES || files.length >= MAX_FILES || bytes + size > MAX_BYTES) {
        skipped += 1;
        continue;
      }
      const content = await readFile(real, "utf8");
      if (content.includes("\0")) continue;
      files.push({ path: p, content });
      bytes += size;
    } catch {
      // Deleted since it was listed, or unreadable.
    }
  }
  return { files, skipped };
}
