// Same-origin only. Auth is an HttpOnly cookie the page cannot read; nothing is kept in web storage.
let onAuthLost = () => {};
export const setAuthLostHandler = (fn) => { onAuthLost = fn; };

async function req(method, path, body) {
  const res = await fetch("/api" + path, {
    method,
    credentials: "same-origin",
    headers: { "X-Requested-With": "autopwn", ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401 && path !== "/auth/login") onAuthLost();
  if (!res.ok) {
    const j = await res.json().catch(() => ({}));
    throw new Error(typeof j.detail === "string" ? j.detail : "Request failed");
  }
  return res.status === 204 ? null : res.json();
}

export function query(f) {
  const p = new URLSearchParams();
  f.severity.forEach((s) => p.append("severity", s));
  ["status", "category", "q"].forEach((k) => f[k] && p.set(k, f[k]));
  p.set("sort", f.sort); p.set("order", f.order);
  return p;
}

export const api = {
  me: () => req("GET", "/me"),
  login: (email, password) => req("POST", "/auth/login", { email, password }),
  logout: () => req("POST", "/auth/logout"),
  findings: (f, page, size) => { const p = query(f); p.set("limit", size); p.set("offset", page * size); return req("GET", "/findings?" + p); },
  summary: (f) => req("GET", "/dashboard?" + query(f)),
  createFinding: (b) => req("POST", "/findings", b),
  patchFinding: (id, b) => req("PATCH", "/findings/" + id, b),
  deleteFinding: (id) => req("DELETE", "/findings/" + id),
  users: () => req("GET", "/admin/users"),
  createUser: (b) => req("POST", "/admin/users", b),
  patchUser: (id, b) => req("PATCH", "/admin/users/" + id, b),
  scope: () => req("GET", "/scope"),
  addScope: (b) => req("POST", "/admin/scope", b),
  deleteScope: (id) => req("DELETE", "/admin/scope/" + id),
  jobs: () => req("GET", "/jobs"),
  job: (id) => req("GET", "/jobs/" + id),
  createJob: (b) => req("POST", "/jobs", b),
  cancelJob: (id) => req("POST", "/jobs/" + id + "/cancel"),
  reportUrl: (f) => "/api/report.pdf?" + query(f),
};
