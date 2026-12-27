// Client for the local VCR-RAG service.

// API_PORT values used by .env.example and by the demo setup.
const DEFAULT_BACKENDS = ["http://127.0.0.1:8000", "http://127.0.0.1:8099"];
let found = null;

/** The saved address, or the first default where the service answers. */
export async function backendUrl() {
  const { backend } = await chrome.storage.local.get("backend");
  if (backend) return backend;
  if (found) return found;
  for (const base of DEFAULT_BACKENDS) {
    try {
      const response = await fetch(`${base}/api/v1/health/ready`);
      if ((await response.json()).checks?.migrations) {
        found = base;
        return base;
      }
    } catch { /* nothing, or another program, is listening there */ }
  }
  return DEFAULT_BACKENDS[0];
}

/** Only a service on this computer is accepted: dependency data stays local. */
export function normalizeBackend(text) {
  const url = new URL(text.trim());
  if (url.protocol !== "http:" || !["127.0.0.1", "localhost"].includes(url.hostname)) {
    throw new Error("Use an address on this computer, such as http://127.0.0.1:8000.");
  }
  return url.origin;
}

async function call(method, path, body) {
  const base = await backendUrl();
  let response;
  try {
    response = await fetch(`${base}/api/v1${path}`, {
      method,
      headers: body ? { "Content-Type": "application/json" } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Error(`The VCR-RAG service at ${base} is not running.`);
  }
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const error = new Error(data?.detail || `The service returned ${response.status}.`);
    error.status = response.status;
    throw error;
  }
  return data;
}

/** One request per file keeps each body under the service's size limit. */
export async function reviewFiles(repository, revision, { files, allFiles }) {
  const merged = { repository, revision, files: [], findings: [], changes: {}, failed: [] };
  for (const file of files) {
    try {
      const part = await call("POST", "/reviews", {
        repository, revision, files: [file], all_files: allFiles,
      });
      merged.files.push(...part.files);
      for (const [name, count] of Object.entries(part.changes)) {
        merged.changes[name] = (merged.changes[name] || 0) + count;
      }
    } catch (error) {
      if (error.status !== 422 && error.status !== 413) throw error;
      merged.failed.push({ entry: file.path, reason: error.message });
    }
  }
  merged.findings = await findings(repository);
  return merged;
}

export const findings = (repository) =>
  call("GET", `/reviews/findings?repository=${encodeURIComponent(repository)}`);
export const reassess = (repository) => call("POST", "/reviews/reassess", { repository });
export const explain = (id) => call("POST", `/reviews/findings/${id}/explain`);
export const saveWorkaround = (id, body) => call("POST", `/reviews/findings/${id}/workaround`, body);
export const removeWorkaround = (id) => call("DELETE", `/reviews/findings/${id}/workaround`);
export const ready = () => call("GET", "/health/ready");
