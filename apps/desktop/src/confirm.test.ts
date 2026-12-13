// First field test (2026-12): deletions went ahead without waiting for an answer, and a
// password that was too short was reported as "do not match".

import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { LEAVE_LOCALLY, ERROR_CODES, newPasswordProblem } from "./model";

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) return sources(path);
    return /\.tsx?$/.test(e.name) && !e.name.includes(".test.") ? [path] : [];
  });
}

/** Source without comments. */
function code(path: string): string {
  return readFileSync(path, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "");
}

describe("field test 2026-12", () => {
  it("smoke_ui_destructive_actions_wait_for_an_answer", () => {
    const files = sources(import.meta.dirname);
    expect(files.length).toBeGreaterThan(10);
    for (const path of files) {
      // The dialog plugin turns these into promises, which an `if` always takes as "yes".
      expect(code(path), path).not.toMatch(/window\s*\.\s*(confirm|alert|prompt)\b/);
      expect(code(path), path).not.toMatch(/(^|[^.\w])(confirm|alert|prompt)\(/m);
      // Our own question must be awaited.
      expect(code(path), path).not.toMatch(/if\s*\(\s*!?\s*\(?\s*ask\(/);
    }
    // Every command that destroys something is called in a function that asks first.
    const all = files.map(code).join("\n");
    for (const call of ["api.deleteItem(item.id)", "api.deleteFolderTree(", "api.removeMember(", "api.leaveSharedVault(v.id, del)"]) {
      for (let at = all.indexOf(call); at >= 0; at = all.indexOf(call, at + 1)) {
        const start = all.lastIndexOf("async function", at);
        expect(all.slice(start, at), call).toMatch(/await ask\(/);
      }
      expect(all, call).toContain(call);
    }
  });

  it("smoke_ui_new_password_length_before_match", () => {
    expect(newPasswordProblem("kisa", "baska", 8)).toBe("tooShort");
    expect(newPasswordProblem("kisa", "kisa", 8)).toBe("tooShort");
    expect(newPasswordProblem("yeterince uzun", "yeterince uzu", 8)).toBe("mismatch");
    expect(newPasswordProblem("yeterince uzun", "yeterince uzun", 8)).toBeNull();
    // Characters as the core counts them, not UTF-16 units.
    expect(newPasswordProblem("🔑🔑🔑🔑", "🔑🔑🔑🔑", 8)).toBe("tooShort");
  });

  it("smoke_ui_no_server_error_traps_a_vault", () => {
    for (const code of LEAVE_LOCALLY) expect(ERROR_CODES).toContain(code);
    expect(LEAVE_LOCALLY).toContain("syncOffline");
  });
});
