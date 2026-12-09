import { useCallback, useEffect, useState } from "react";
import { api, setAuthLostHandler } from "./api.js";

const SEV = ["critical", "high", "medium", "low", "info"];
const CATS = ["injection", "xss", "auth", "misconfiguration", "exposure", "crypto", "other"];
const STATUS = ["open", "verified", "fixed"];
const PAGE = 25;
// Preview only. The server computes and stores the real severity.
const sevOf = (c) => (c >= 9 ? "critical" : c >= 7 ? "high" : c >= 4 ? "medium" : c > 0 ? "low" : "info");
const FRESH = { severity: [], status: "", category: "", q: "", sort: "created_at", order: "desc" };

export default function App() {
  const [me, setMe] = useState(undefined);
  const [tab, setTab] = useState("findings");
  useEffect(() => { setAuthLostHandler(() => setMe(null)); api.me().then(setMe).catch(() => setMe(null)); }, []);
  if (me === undefined) return <p className="pad">Loading</p>;
  if (!me) return <Login onDone={setMe} />;
  return (
    <>
      <header className="bar">
        <strong>Autopwn-AI Console</strong>
        <nav>
          <button aria-current={tab === "findings"} onClick={() => setTab("findings")}>Findings</button>
          <button aria-current={tab === "scans"} onClick={() => setTab("scans")}>Scans</button>
          {me.role === "admin" && <button aria-current={tab === "scope"} onClick={() => setTab("scope")}>Scope</button>}
          {me.role === "admin" && <button aria-current={tab === "users"} onClick={() => setTab("users")}>Users</button>}
        </nav>
        <span className="who">{me.email} ({me.role})
          <button onClick={() => api.logout().finally(() => setMe(null))}>Sign out</button></span>
      </header>
      <main className="pad">{tab === "findings" ? <Findings me={me} /> : tab === "scans" ? <Scans /> : tab === "scope" ? <Scope /> : <Users me={me} />}</main>
    </>
  );
}

function Login({ onDone }) {
  const [email, setEmail] = useState(""); const [pw, setPw] = useState(""); const [err, setErr] = useState("");
  const go = (e) => { e.preventDefault(); setErr(""); api.login(email, pw).then(onDone).catch((x) => setErr(x.message)); };
  return (
    <main className="login">
      <h1>Sign in</h1>
      <form onSubmit={go}>
        <label>Email<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required maxLength={254} /></label>
        <label>Password<input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" required maxLength={256} /></label>
        {err && <p className="err" role="alert">{err}</p>}
        <button className="primary">Sign in</button>
      </form>
    </main>
  );
}

function Findings({ me }) {
  const [f, setF] = useState(FRESH); const [draftQ, setDraftQ] = useState("");
  const [page, setPage] = useState(0); const [data, setData] = useState({ total: 0, items: [] });
  const [sum, setSum] = useState(null); const [err, setErr] = useState(""); const [adding, setAdding] = useState(false);
  const load = useCallback(() => {
    setErr("");
    Promise.all([api.findings(f, page, PAGE), api.summary(f)])
      .then(([d, s]) => { setData(d); setSum(s); }).catch((x) => setErr(x.message));
  }, [f, page]);
  useEffect(load, [load]);
  const set = (patch) => { setPage(0); setF((p) => ({ ...p, ...patch })); };
  const toggleSev = (s) => set({ severity: f.severity.includes(s) ? f.severity.filter((x) => x !== s) : [...f.severity, s] });
  const sortBy = (k) => set({ sort: k, order: f.sort === k && f.order === "desc" ? "asc" : "desc" });
  const th = (k, label) => <th aria-sort={f.sort === k ? (f.order === "asc" ? "ascending" : "descending") : "none"}>
    <button className="link" onClick={() => sortBy(k)}>{label}{f.sort === k ? (f.order === "asc" ? " ↑" : " ↓") : ""}</button></th>;
  const admin = me.role === "admin";
  return (
    <>
      {err && <p className="err" role="alert">{err}</p>}
      {sum && <Summary s={sum} />}
      <section className="filters" aria-label="Filters">
        <fieldset><legend>Severity</legend>
          {SEV.map((s) => <label key={s} className="chk"><input type="checkbox" checked={f.severity.includes(s)} onChange={() => toggleSev(s)} />{s}</label>)}
        </fieldset>
        <label>Status<select value={f.status} onChange={(e) => set({ status: e.target.value })}><option value="">Any</option>{STATUS.map((s) => <option key={s}>{s}</option>)}</select></label>
        <label>Category<select value={f.category} onChange={(e) => set({ category: e.target.value })}><option value="">Any</option>{CATS.map((s) => <option key={s}>{s}</option>)}</select></label>
        <form onSubmit={(e) => { e.preventDefault(); set({ q: draftQ.trim() }); }}>
          <label>Search title or target<input value={draftQ} maxLength={100} onChange={(e) => setDraftQ(e.target.value)} /></label>
          <button>Search</button>
        </form>
        <button onClick={() => { setDraftQ(""); set(FRESH); }}>Clear filters</button>
        <a className="btn" href={api.reportUrl(f)}>Download PDF report</a>
        <button className="primary" onClick={() => setAdding(!adding)}>{adding ? "Cancel" : "Add finding"}</button>
      </section>
      {adding && <NewFinding onSaved={() => { setAdding(false); load(); }} />}
      <div className="scroll"><table>
        <thead><tr>{th("severity", "Severity")}{th("cvss", "CVSS")}{th("title", "Title")}{th("target", "Target")}{th("category", "Category")}{th("status", "Status")}{th("created_at", "Created")}{admin && <th>Owner</th>}<th>Actions</th></tr></thead>
        <tbody>
          {data.items.length === 0 && <tr><td colSpan={9}>No findings match. Clear the filters or add a finding.</td></tr>}
          {data.items.map((r) => <Row key={r.id} r={r} admin={admin} onChange={load} />)}
        </tbody>
      </table></div>
      <p className="pager">{data.total} findings
        <button disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
        <button disabled={(page + 1) * PAGE >= data.total} onClick={() => setPage(page + 1)}>Next</button></p>
    </>
  );
}

function Row({ r, admin, onChange }) {
  const [confirm, setConfirm] = useState(false); const [open, setOpen] = useState(false);
  const fail = (x) => alert(x.message);
  return (
    <>
      <tr>
        <td><span className={"sev s-" + r.severity}>{r.severity}</span></td>
        <td className="num">{r.cvss.toFixed(1)}</td>
        <td><button className="link" aria-expanded={open} onClick={() => setOpen(!open)}>{r.title}</button></td>
        <td>{r.target}</td><td>{r.category}</td>
        <td><select value={r.status} aria-label={"Status of " + r.title} onChange={(e) => api.patchFinding(r.id, { status: e.target.value }).then(onChange).catch(fail)}>
          {STATUS.map((s) => <option key={s}>{s}</option>)}</select></td>
        <td>{r.created_at.slice(0, 10)}</td>
        {admin && <td>{r.owner_email}</td>}
        <td>{confirm
          ? <><button className="danger" onClick={() => api.deleteFinding(r.id).then(onChange).catch(fail)}>Confirm delete</button><button onClick={() => setConfirm(false)}>Keep</button></>
          : <button onClick={() => setConfirm(true)}>Delete</button>}</td>
      </tr>
      {open && <tr className="detail"><td colSpan={9}>
        <p><b>Detection.</b> {r.detection || "Not recorded"}</p>
        <p><b>Remediation.</b> {r.remediation || "Not recorded"}</p></td></tr>}
    </>
  );
}

function Summary({ s }) {
  const max = Math.max(1, ...s.weekly.map((w) => w.count));
  return (
    <section className="summary" aria-label="Summary">
      <dl className="stats">
        <div><dt>Findings</dt><dd>{s.total}</dd></div>
        <div><dt>Not fixed</dt><dd>{s.open}</dd></div>
        <div><dt>Mean CVSS</dt><dd>{s.mean_cvss.toFixed(1)}</dd></div>
      </dl>
      <table className="mini"><thead><tr><th>Severity</th><th>Count</th><th>Share</th></tr></thead>
        <tbody>{SEV.map((k) => <tr key={k}><td><span className={"sev s-" + k}>{k}</span></td><td className="num">{s.by_severity[k]}</td>
          <td><svg width="120" height="8" role="img" aria-label={k + " share"}><rect width="120" height="8" className="track" />
            <rect width={s.total ? (120 * s.by_severity[k]) / s.total : 0} height="8" className={"fill s-" + k} /></svg></td></tr>)}</tbody></table>
      <div>
        <p className="cap">New findings per week</p>
        {s.weekly.length === 0 ? <p>No data yet.</p> :
          <svg width={s.weekly.length * 22} height="70" role="img" aria-label="Weekly new findings">
            {s.weekly.map((w, i) => { const h = Math.round((w.count / max) * 56) + 2; return (
              <rect key={w.week} x={i * 22 + 2} y={64 - h} width="16" height={h} className="bar-fill"><title>{w.week}: {w.count}</title></rect>); })}
          </svg>}
      </div>
    </section>
  );
}

function NewFinding({ onSaved }) {
  const [v, setV] = useState({ target: "", title: "", category: "injection", cvss: "5.0", status: "open", detection: "", remediation: "" });
  const [err, setErr] = useState("");
  const on = (k) => (e) => setV({ ...v, [k]: e.target.value });
  const cv = Number(v.cvss);
  const save = (e) => { e.preventDefault(); setErr(""); api.createFinding({ ...v, cvss: cv }).then(onSaved).catch((x) => setErr(x.message)); };
  return (
    <form className="panel" onSubmit={save}>
      <label>Target<input value={v.target} onChange={on("target")} required maxLength={255} /></label>
      <label>Title<input value={v.title} onChange={on("title")} required maxLength={200} /></label>
      <label>Category<select value={v.category} onChange={on("category")}>{CATS.map((c) => <option key={c}>{c}</option>)}</select></label>
      <label>CVSS score<input type="number" min="0" max="10" step="0.1" value={v.cvss} onChange={on("cvss")} required /></label>
      <p>Severity will be recorded as <span className={"sev s-" + sevOf(cv)}>{sevOf(cv)}</span></p>
      <label>Detection guidance<textarea value={v.detection} onChange={on("detection")} maxLength={4000} rows={3} /></label>
      <label>Remediation<textarea value={v.remediation} onChange={on("remediation")} maxLength={4000} rows={3} /></label>
      {err && <p className="err" role="alert">{err}</p>}
      <button className="primary">Save finding</button>
    </form>
  );
}

function Users({ me }) {
  const [list, setList] = useState([]); const [err, setErr] = useState("");
  const [n, setN] = useState({ email: "", password: "", role: "analyst" });
  const load = useCallback(() => api.users().then(setList).catch((x) => setErr(x.message)), []);
  useEffect(() => { load(); }, [load]);
  const patch = (id, b) => api.patchUser(id, b).then(load).catch((x) => setErr(x.message));
  return (
    <>
      <h1>Users</h1>
      {err && <p className="err" role="alert">{err}</p>}
      <div className="scroll"><table>
        <thead><tr><th>Email</th><th>Role</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody>{list.map((u) => <tr key={u.id}>
          <td>{u.email}</td>
          <td><select value={u.role} disabled={u.id === me.id} aria-label={"Role of " + u.email} onChange={(e) => patch(u.id, { role: e.target.value })}><option>analyst</option><option>admin</option></select></td>
          <td>{u.is_active ? "Active" : "Deactivated"}</td>
          <td><button disabled={u.id === me.id} onClick={() => patch(u.id, { is_active: !u.is_active })}>{u.is_active ? "Deactivate" : "Reactivate"}</button></td></tr>)}</tbody>
      </table></div>
      <form className="panel" onSubmit={(e) => { e.preventDefault(); setErr(""); api.createUser(n).then(() => { setN({ email: "", password: "", role: "analyst" }); load(); }).catch((x) => setErr(x.message)); }}>
        <h2>Create user</h2>
        <label>Email<input type="email" value={n.email} onChange={(e) => setN({ ...n, email: e.target.value })} required maxLength={254} /></label>
        <label>Temporary password (12+ characters)<input type="password" value={n.password} onChange={(e) => setN({ ...n, password: e.target.value })} required minLength={12} maxLength={256} autoComplete="new-password" /></label>
        <label>Role<select value={n.role} onChange={(e) => setN({ ...n, role: e.target.value })}><option>analyst</option><option>admin</option></select></label>
        <button className="primary">Create user</button>
      </form>
    </>
  );
}

function Scans() {
  const [jobs, setJobs] = useState([]); const [scope, setScope] = useState([]); const [err, setErr] = useState("");
  const [v, setV] = useState({ target: "", goal: "", domain: "web", dry_run: false, authorized: false });
  const [open, setOpen] = useState(null); const [log, setLog] = useState("");
  const load = useCallback(() => api.jobs().then(setJobs).catch((x) => setErr(x.message)), []);
  useEffect(() => { load(); api.scope().then(setScope).catch(() => {}); }, [load]);
  const live = jobs.some((j) => j.status === "queued" || j.status === "running");
  useEffect(() => { if (!live) return; const t = setInterval(load, 3000); return () => clearInterval(t); }, [live, load]);
  const sel = jobs.find((j) => j.id === open);
  const selLive = sel && (sel.status === "queued" || sel.status === "running");
  useEffect(() => {
    if (!open) return;
    const get = () => api.job(open).then((j) => setLog(j.log)).catch(() => {});
    get();
    if (!selLive) return;
    const t = setInterval(get, 3000); return () => clearInterval(t);
  }, [open, selLive]);
  const send = (e) => { e.preventDefault(); setErr(""); api.createJob(v).then((j) => { setOpen(j.id); setV({ ...v, goal: "", authorized: false }); load(); }).catch((x) => setErr(x.message)); };
  const inc = scope.filter((s) => !s.excluded), exc = scope.filter((s) => s.excluded);
  return (
    <>
      <h1>Scans</h1>
      {err && <p className="err" role="alert">{err}</p>}
      <div className="split">
        <form className="panel" onSubmit={send}>
          <h2>Send an order to the engine</h2>
          <label>Target (hostname, IP or CIDR inside approved scope)<input value={v.target} onChange={(e) => setV({ ...v, target: e.target.value })} required maxLength={253} /></label>
          <label>Goal in plain language<textarea rows={3} value={v.goal} onChange={(e) => setV({ ...v, goal: e.target.value })} required minLength={3} maxLength={600} placeholder="Map the host and check the login and search endpoints for injection" /></label>
          <label>Domain<select value={v.domain} onChange={(e) => setV({ ...v, domain: e.target.value })}>{["web", "network", "server", "mobile"].map((d) => <option key={d}>{d}</option>)}</select></label>
          <label className="chk"><input type="checkbox" checked={v.dry_run} onChange={(e) => setV({ ...v, dry_run: e.target.checked })} />Dry run (assemble the engine, no model calls)</label>
          <label className="chk"><input type="checkbox" checked={v.authorized} onChange={(e) => setV({ ...v, authorized: e.target.checked })} />I own this target or have written permission to test it.</label>
          <button className="primary" disabled={!v.authorized}>Queue scan</button>
        </form>
        <div>
          <h2>Approved scope</h2>
          {scope.length === 0 ? <p>No scope is defined. An admin must add targets before scans can run.</p> : <>
            <p className="cap">In scope</p><ul className="plain">{inc.map((s) => <li key={s.id}><code>{s.pattern}</code></li>)}</ul>
            {exc.length > 0 && <><p className="cap">Excluded</p><ul className="plain">{exc.map((s) => <li key={s.id}><code>{s.pattern}</code></li>)}</ul></>}</>}
        </div>
      </div>
      <div className="scroll"><table>
        <thead><tr><th>Target</th><th>Goal</th><th>Status</th><th>Imported</th><th>Created</th><th>Actions</th></tr></thead>
        <tbody>
          {jobs.length === 0 && <tr><td colSpan={6}>No scans yet. Queue one above.</td></tr>}
          {jobs.map((j) => <tr key={j.id}>
            <td>{j.target}</td><td>{j.goal}</td>
            <td><span className={"st st-" + j.status}>{j.status}</span>{j.dry_run ? " (dry run)" : ""}{j.error ? " - " + j.error : ""}</td>
            <td className="num">{j.imported}</td><td>{j.created_at.slice(0, 16).replace("T", " ")}</td>
            <td><button onClick={() => setOpen(open === j.id ? null : j.id)}>{open === j.id ? "Hide log" : "Log"}</button>
              {(j.status === "queued" || j.status === "running") && <button className="danger" onClick={() => api.cancelJob(j.id).then(load).catch((x) => setErr(x.message))}>Cancel</button>}</td>
          </tr>)}
        </tbody>
      </table></div>
      {open && <pre className="log" aria-label="Engine output">{log || "No output yet."}</pre>}
    </>
  );
}

function Scope() {
  const [list, setList] = useState([]); const [err, setErr] = useState("");
  const [n, setN] = useState({ pattern: "", excluded: false });
  const load = useCallback(() => api.scope().then(setList).catch((x) => setErr(x.message)), []);
  useEffect(() => { load(); }, [load]);
  return (
    <>
      <h1>Approved scope</h1>
      <p>Only targets matching an entry below can be scanned. Exclusions always win. Use a hostname, <code>*.domain</code>, an IP, or a CIDR range.</p>
      {err && <p className="err" role="alert">{err}</p>}
      <div className="scroll"><table>
        <thead><tr><th>Pattern</th><th>Type</th><th>Actions</th></tr></thead>
        <tbody>{list.length === 0 && <tr><td colSpan={3}>No entries yet.</td></tr>}
          {list.map((s) => <tr key={s.id}><td><code>{s.pattern}</code></td><td>{s.excluded ? "Excluded" : "In scope"}</td>
            <td><button onClick={() => api.deleteScope(s.id).then(load).catch((x) => setErr(x.message))}>Remove</button></td></tr>)}</tbody>
      </table></div>
      <form className="panel" onSubmit={(e) => { e.preventDefault(); setErr(""); api.addScope(n).then(() => { setN({ pattern: "", excluded: false }); load(); }).catch((x) => setErr(x.message)); }}>
        <h2>Add entry</h2>
        <label>Pattern<input value={n.pattern} onChange={(e) => setN({ ...n, pattern: e.target.value })} required maxLength={260} /></label>
        <label className="chk"><input type="checkbox" checked={n.excluded} onChange={(e) => setN({ ...n, excluded: e.target.checked })} />Exclude (never touch)</label>
        <button className="primary">Add entry</button>
      </form>
    </>
  );
}
