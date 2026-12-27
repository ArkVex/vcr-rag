import assert from "node:assert/strict";
import { test } from "node:test";
import { normalizeBackend } from "../lib/backend.js";
import {
  parseRepositoryUrl, readDependencyFiles, resolveRevision, selectFiles, slimLockfile,
} from "../lib/github.js";

test("repository pages are recognised and other pages are not", () => {
  assert.deepEqual(parseRepositoryUrl("https://github.com/acme/shop"),
    { repository: "acme/shop", refPath: null });
  assert.equal(parseRepositoryUrl("https://github.com/acme/shop/tree/feat/x/web").refPath, "feat/x/web");
  assert.equal(parseRepositoryUrl("https://github.com/acme/shop/issues/3").refPath, null);
  for (const url of ["https://github.com/", "https://github.com/settings/profile",
    "https://github.com.evil.test/a/b", "http://github.com/a/b", "nonsense"]) {
    assert.equal(parseRepositoryUrl(url), null, url);
  }
});

test("lockfiles win over the manifest beside them; vendored files are ignored", () => {
  const tree = ["web/package.json", "web/package-lock.json", "tool/package.json",
    "requirements-dev.txt", "notes.txt", "node_modules/a/package.json"]
    .map((path) => ({ path, type: "blob" }));
  assert.deepEqual(selectFiles(tree).map((f) => f.path),
    ["requirements-dev.txt", "tool/package.json", "web/package-lock.json"]);
});

test("only a service on this computer is accepted", () => {
  assert.equal(normalizeBackend("http://localhost:8099/x"), "http://localhost:8099");
  for (const bad of ["https://example.com", "http://127.0.0.1.evil.test", "ftp://localhost"]) {
    assert.throws(() => normalizeBackend(bad));
  }
});

test("branch names containing a slash are resolved", async (t) => {
  t.mock.method(globalThis, "fetch", async (url) => String(url).endsWith("/commits/feat%2Fx")
    ? Response.json({ sha: "abc" }) : new Response("{}", { status: 404 }));
  assert.deepEqual(await resolveRevision("a/b", "feat/x/web"), { revision: "abc", label: "feat/x" });
  await assert.rejects(resolveRevision("a/b", "gone"), /could not be resolved/);
});

test("oversized files are listed and a cut file list never closes findings", async (t) => {
  t.mock.method(globalThis, "fetch", async (url) => String(url).includes("api.github.com")
    ? Response.json({ truncated: true, tree: [
      { path: "package-lock.json", type: "blob", size: 9e6 },
      { path: "requirements.txt", type: "blob", size: 10 }] })
    : new Response("flask==2.2.4"));
  const result = await readDependencyFiles("a/b", "abc");
  assert.deepEqual(result.files, [{ path: "requirements.txt", content: "flask==2.2.4" }]);
  assert.equal(result.allFiles, null);
  assert.equal(result.skipped.length, 2);
});

test("slimming a lockfile keeps names, versions, ranges and link targets", () => {
  const entry = { version: "1.0.0", resolved: "https://x/y.tgz", integrity: "sha512-abc", dev: true };
  const v3 = { lockfileVersion: 3, packages: {
    "": { dependencies: { license: "^1.0.0" } },
    "node_modules/license": entry,
    "node_modules/app": { resolved: "packages/app", link: true },
  } };
  assert.deepEqual(JSON.parse(slimLockfile(JSON.stringify(v3))).packages, {
    "": { dependencies: { license: "^1.0.0" } },
    "node_modules/license": { version: "1.0.0", dev: true },
    "node_modules/app": { resolved: "packages/app", link: true },
  });
  const v1 = { lockfileVersion: 1, dependencies: {
    license: { ...entry, requires: { os: "1" }, dependencies: { os: entry } } } };
  assert.deepEqual(JSON.parse(slimLockfile(JSON.stringify(v1))).dependencies, {
    license: { version: "1.0.0", dev: true, requires: { os: "1" },
      dependencies: { os: { version: "1.0.0", dev: true } } } });
  assert.equal(slimLockfile("{broken"), "{broken");
});
