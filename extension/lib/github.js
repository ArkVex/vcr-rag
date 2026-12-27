// Reads dependency files of one public repository revision. Read-only, no token.

const RESERVED = new Set([
  "about", "apps", "codespaces", "collections", "customer-stories", "enterprise", "explore",
  "features", "issues", "login", "marketplace", "new", "notifications", "orgs", "pricing",
  "pulls", "search", "security", "settings", "signup", "sponsors", "team", "topics", "trending",
  "users",
]);
const MAX_READ_BYTES = 8 * 1024 * 1024;
export const MAX_FILE_BYTES = 512 * 1024; // accepted by the service
export const MAX_FILES = 10;

/** {repository, refPath} for a github.com repository page, else null. */
export function parseRepositoryUrl(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" || parsed.hostname !== "github.com") return null;
  const [owner, name, view, ...rest] = parsed.pathname.split("/").filter(Boolean);
  if (!owner || !name || RESERVED.has(owner.toLowerCase())) return null;
  const valid = /^[A-Za-z0-9_.-]{1,100}$/;
  const repo = name.replace(/\.git$/, "");
  if (!valid.test(owner) || !valid.test(repo)) return null;
  const refPath = ["tree", "blob", "commit"].includes(view) && rest.length
    ? rest.map(decodeURIComponent).join("/")
    : null;
  return { repository: `${owner}/${repo}`, refPath };
}

const UNUSED = new Set([
  "integrity", "engines", "funding", "license", "licenses", "bin", "os", "cpu", "deprecated",
  "hasInstallScript", "peerDependenciesMeta",
]);

/**
 * Lockfile without fields the review does not use (hashes, download addresses, licences).
 * Names, versions, locations and requested ranges are kept, so the result is the same.
 */
export function slimLockfile(text) {
  let lock;
  try {
    lock = JSON.parse(text);
  } catch {
    return text; // the service reports the syntax error
  }
  const slim = (entry) => {
    if (entry === null || typeof entry !== "object") return entry;
    return Object.fromEntries(Object.entries(entry).filter(
      ([key]) => !UNUSED.has(key) && (key !== "resolved" || entry.link),
    ));
  };
  const slimAll = (entries) => Object.fromEntries(
    Object.entries(entries).map(([key, entry]) => {
      const kept = slim(entry);
      // Version 1 lockfiles nest further packages under "dependencies".
      if (lock.lockfileVersion === 1 && kept?.dependencies) {
        kept.dependencies = slimAll(kept.dependencies);
      }
      return [key, kept];
    }),
  );
  if (lock?.packages) {
    return JSON.stringify({
      name: lock.name, lockfileVersion: lock.lockfileVersion, packages: slimAll(lock.packages),
    });
  }
  return lock?.dependencies
    ? JSON.stringify({ ...lock, dependencies: slimAll(lock.dependencies) }) : text;
}

/** Dependency files worth reviewing, nearest the root first. */
export function selectFiles(tree) {
  const files = tree.filter(
    (item) => item.type === "blob" && !/(^|\/)(node_modules|vendor|\.git)\//.test(item.path),
  );
  const base = (path) => path.slice(path.lastIndexOf("/") + 1).toLowerCase();
  const dir = (path) => path.slice(0, path.lastIndexOf("/") + 1);
  const locked = new Set(
    files.filter((f) => base(f.path) === "package-lock.json").map((f) => dir(f.path)),
  );
  return files
    .filter((f) => {
      const name = base(f.path);
      if (name === "package-lock.json") return true;
      // A lockfile says which versions are installed; the manifest beside it does not.
      if (name === "package.json") return !locked.has(dir(f.path));
      return name.endsWith(".txt") && (name.includes("requirements") || name.startsWith("req"));
    })
    .sort((a, b) => a.path.split("/").length - b.path.split("/").length
      || a.path.localeCompare(b.path));
}

async function api(path) {
  const response = await fetch(`https://api.github.com${path}`, {
    headers: { Accept: "application/vnd.github+json" },
    credentials: "omit",
  });
  if (response.status === 403 || response.status === 429) {
    throw new Error("GitHub's hourly limit for anonymous requests is used up. Try again later.");
  }
  if (!response.ok) {
    const error = new Error(`GitHub returned ${response.status} for this repository.`);
    error.status = response.status;
    throw error;
  }
  return response.json();
}

/** Resolve the page's branch, tag or commit to a commit id. Branch names may contain "/". */
export async function resolveRevision(repository, refPath) {
  if (!refPath) {
    const commit = await api(`/repos/${repository}/commits/HEAD`);
    return { revision: commit.sha, label: "default branch" };
  }
  const parts = refPath.split("/");
  for (let n = 1; n <= Math.min(parts.length, 5); n += 1) {
    const ref = parts.slice(0, n).join("/");
    try {
      const commit = await api(`/repos/${repository}/commits/${encodeURIComponent(ref)}`);
      return { revision: commit.sha, label: ref };
    } catch (error) {
      if (![404, 409, 422].includes(error.status)) throw error;
    }
  }
  throw new Error("The branch or commit on this page could not be resolved.");
}

export async function readDependencyFiles(repository, revision) {
  const { tree, truncated } = await api(`/repos/${repository}/git/trees/${revision}?recursive=1`);
  const selected = selectFiles(tree);
  const skipped = [];
  const files = [];
  for (const item of selected) {
    if (item.size > MAX_READ_BYTES) {
      skipped.push({ entry: item.path, reason: "larger than 8 MB" });
    } else if (files.length === MAX_FILES) {
      skipped.push({ entry: item.path, reason: `only ${MAX_FILES} files are read per review` });
    } else {
      files.push(item.path);
    }
  }
  if (truncated) {
    skipped.push({ entry: "repository", reason: "file list was cut by GitHub; files may be missing" });
  }
  const read = async (path) => {
    const encoded = path.split("/").map(encodeURIComponent).join("/");
    const response = await fetch(
      `https://raw.githubusercontent.com/${repository}/${revision}/${encoded}`,
      { credentials: "omit" },
    );
    if (!response.ok) throw new Error(`${path} could not be read (${response.status}).`);
    return response.text();
  };
  const paths = new Set(tree.map((item) => item.path));
  const contents = await Promise.all(
    files.map(async (path) => {
      const content = await read(path);
      const file = { path, content };
      const sibling = path.replace(/package-lock\.json$/, "package.json");
      if (sibling !== path && paths.has(sibling) && /"lockfileVersion"\s*:\s*1\b/.test(content)) {
        file.package_json = await read(sibling);
      }
      if (sibling !== path) file.content = slimLockfile(content);
      return file;
    }),
  );
  const fits = (file) => new Blob([file.content]).size <= MAX_FILE_BYTES;
  for (const file of contents) {
    if (!fits(file)) skipped.push({ entry: file.path, reason: "too large for the service" });
  }
  return {
    files: contents.filter(fits),
    // null when the list is incomplete, so a missing entry never closes a finding.
    allFiles: truncated ? null : selected.map((item) => item.path),
    skipped,
  };
}
