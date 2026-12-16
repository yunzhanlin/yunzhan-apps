import test from "node:test";
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import assert from "node:assert/strict";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
test("separate theme feed is reproducible, signed and isolated from the v1 app catalog", () => {
  const dir = mkdtempSync(join(tmpdir(), "qingya-"));
  const key = join(dir, "test-key");
  const run = (...args) =>
    execFileSync(process.execPath, ["tools/theme.mjs", ...args], {
      stdio: "pipe",
    });
  const catalog = () => readFileSync("dist/catalog-v1.json");
  const before = catalog();
  try {
    run("test-key", key);
    run("build", join(dir, "a"), key);
    run("build", join(dir, "b"), key);
    for (const file of [
      "themes-v1.json",
      "themes-v1.sig",
      "qingya-1.0.0.yztheme",
    ])
      assert.deepEqual(
        readFileSync(join(dir, "a", file)),
        readFileSync(join(dir, "b", file)),
      );
    run("verify", join(dir, "a"), key + ".pub");
    assert.throws(() =>
      run("verify", join(dir, "a"), "signatures/catalog-v1.pub.pem"),
    );
    writeFileSync(join(dir, "a", "qingya-1.0.0.yztheme"), "{}");
    assert.throws(
      () => run("verify", join(dir, "a"), key + ".pub"),
      (error) => error.status === 1 && error.stderr.length < 8192 &&
        error.stderr.toString().includes("主题包内容不匹配"),
    );
    assert.throws(() => run("build", join(dir, "a"), key, "../1.0.0"));
    assert.deepEqual(before, catalog());
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
