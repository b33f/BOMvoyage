//! JSON API handlers. Every endpoint takes an optional `as_of` parameter
//! (ISO date, datetime, or commit-sha prefix); the server resolves it once
//! and feeds the same temporal Cypher the CLI uses.

use std::collections::BTreeMap;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use relate::{Database, Value};

use crate::graph::{self, queries};
use crate::server::http::{respond_json, Request};

pub struct Api {
    /// The served database — swap-locked so an on-demand `--repo` scan can
    /// hot-swap which graph the explorer is serving.
    pub db: std::sync::RwLock<Arc<Database>>,
    /// The db FILE path: on-demand scans write each repo to its own
    /// sibling file (nothing from two repos ever mixes in one store).
    pub db_path: PathBuf,
    pub repo_name: String,
    /// The github spec currently being served (`--repo` or the last
    /// on-demand swap), if any — the UI prepopulates its repo box from it.
    pub repo_spec: std::sync::RwLock<Option<String>>,
    /// The background history walker's current phase (main.rs), for the
    /// scan-progress overlay.
    pub walk_phase: Option<Arc<std::sync::Mutex<String>>>,
}

impl Api {
    fn current_db(&self) -> Arc<Database> {
        self.db.read().expect("db lock").clone()
    }

    /// The display name of the CURRENTLY served database: the live META
    /// row's name (updates on a repo swap), else the startup fallback.
    fn current_name(&self) -> String {
        match self.current_db().connect() {
            Ok(mut conn) => match conn.query(queries::META) {
                Ok(result) => result
                    .rows
                    .first()
                    .and_then(|r| r.first())
                    .and_then(|v| v.as_string().map(str::to_string))
                    .unwrap_or_else(|| self.repo_name.clone()),
                Err(_) => self.repo_name.clone(),
            },
            Err(_) => self.repo_name.clone(),
        }
    }
}

/// Query parameter extraction: the first value of `name`.
fn qp(req: &Request, name: &str) -> Option<String> {
    req.query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (k == name).then(|| url_decode(v))
    })
}

/// Mutation keywords that must never appear in a console query. A mutation
/// may follow a read clause (`MATCH … SET …`, `WITH … CREATE …`), so a
/// prefix check is not enough — the whole statement is scanned.
const MUTATION_KEYWORDS: &[&str] = &[
    "CREATE", "MERGE", "DELETE", "SET", "REMOVE", "DROP", "DETACH", "CALL", "FOREACH", "LOAD",
    "USE",
];

/// Return the first mutation keyword found in `cypher`, ignoring string
/// literals, backtick-quoted identifiers and comments. `LOAD` only counts
/// when immediately followed by `CSV` (the `LOAD CSV` clause).
pub fn contains_mutation(cypher: &str) -> Option<&'static str> {
    let bytes = cypher.as_bytes();
    let mut i = 0;
    let mut prev_word: Option<String> = None;
    while i < bytes.len() {
        match bytes[i] {
            // String literals: skip to the closing quote (handling \' escapes).
            b'\'' | b'"' => {
                let quote = bytes[i];
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                    } else if bytes[i] == quote {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                prev_word = None;
            }
            // Backtick-quoted identifiers.
            b'`' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'`' {
                    i += 1;
                }
                i = (i + 1).min(bytes.len());
                prev_word = None;
            }
            // Line comment.
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                prev_word = None;
            }
            // Block comment.
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                prev_word = None;
            }
            b'A'..=b'Z' | b'a'..=b'z' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &cypher[start..i];
                let upper = word.to_ascii_uppercase();
                if upper == "CSV" && prev_word.as_deref() == Some("LOAD") {
                    return Some("LOAD CSV");
                }
                if MUTATION_KEYWORDS.contains(&upper.as_str()) && upper != "LOAD" {
                    return Some(match upper.as_str() {
                        "CREATE" => "CREATE",
                        "MERGE" => "MERGE",
                        "DELETE" => "DELETE",
                        "SET" => "SET",
                        "REMOVE" => "REMOVE",
                        "DROP" => "DROP",
                        "DETACH" => "DETACH",
                        "CALL" => "CALL",
                        "FOREACH" => "FOREACH",
                        "USE" => "USE",
                        _ => unreachable!(),
                    });
                }
                prev_word = Some(upper);
            }
            _ => {
                if !bytes[i].is_ascii_whitespace() {
                    prev_word = None;
                }
                i += 1;
            }
        }
    }
    None
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

impl Api {
    pub fn handle(&self, stream: &mut TcpStream, req: &Request) -> std::io::Result<()> {
        let result: std::io::Result<serde_json::Value> =
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/api/meta") => self.meta(),
                ("GET", "/api/graph") => {
                    self.graph(qp(req, "as_of").as_deref(), qp(req, "depth").as_deref())
                }
                ("GET", "/api/history") => self.history(qp(req, "name").as_deref()),
                ("GET", "/api/usage") => self.usage(qp(req, "purl").as_deref()),
                ("GET", "/api/diff") => {
                    self.diff(qp(req, "from").as_deref(), qp(req, "to").as_deref())
                }
                ("GET", "/api/commits") => self.commits(),
                ("GET", "/api/update") => Ok(crate::update::snapshot()),
                ("POST", "/api/query") => self.raw_query(&req.body),
                ("POST", "/api/scan-repo") => self.scan_repo(&req.body),
                ("GET", _) | ("POST", _) => Ok(serde_json::json!({"error": "not found"})),
                _ => Ok(serde_json::json!({"error": "method not allowed"})),
            };
        match result {
            Ok(value) => {
                let is_error = value.get("error").is_some();
                respond_json(stream, if is_error { 400 } else { 200 }, &value)
            }
            Err(e) => respond_json(stream, 500, &serde_json::json!({"error": e.to_string()})),
        }
    }

    fn connect(&self) -> std::io::Result<relate::Connection> {
        self.current_db().connect().map_err(rel_io)
    }

    /// `GET /api/meta` — public for the integration tests too.
    pub fn meta(&self) -> std::io::Result<serde_json::Value> {
        let mut conn = self.connect()?;
        let result = conn.query(queries::META).map_err(rel_io)?;
        let head_sha = cell(&result, 0, "head_sha");
        let scanned_at = cell(&result, 0, "scanned_at");
        let scan_quality = cell(&result, 0, "scan_quality");
        let history_head = cell(&result, 0, "history_head");
        // The time-travel data is ready when the history walk has completed
        // for exactly the head the current scan recorded.
        let history_current = !history_head.is_empty() && history_head == head_sha;

        let counts = conn.query(queries::META_COUNTS).map_err(rel_io)?;
        let c_eco = counts.header.columns.iter().position(|c| *c == "eco");
        let c_n = counts.header.columns.iter().position(|c| *c == "n");
        let ecosystems: Vec<serde_json::Value> = counts
            .rows
            .iter()
            .filter_map(|row| {
                let eco = c_eco
                    .and_then(|i| row.get(i))
                    .and_then(|v| v.as_string().map(str::to_string));
                let n = c_n.and_then(|i| row.get(i)).and_then(|v| match v {
                    Value::Int(i) => Some(*i),
                    _ => None,
                });
                eco.zip(n)
                    .map(|(eco, n)| serde_json::json!({"ecosystem": eco, "names": n}))
            })
            .collect();

        let total = conn.query(queries::META_TOTAL).map_err(rel_io)?;
        let total_packages = total
            .rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| match v {
                Value::Int(i) => Some(*i),
                _ => None,
            })
            .unwrap_or(0);

        // Detailed-mode marker: how many packages carry deps.dev data. The
        // UI only offers the vulnerable-dependencies console preset when
        // this is > 0.
        let detailed = conn.query(queries::META_DETAILED).map_err(rel_io)?;
        let detailed_packages = detailed
            .rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| match v {
                Value::Int(i) => Some(*i),
                _ => None,
            })
            .unwrap_or(0);

        let walk = self
            .walk_phase
            .as_ref()
            .and_then(|p| p.lock().ok().map(|g| g.clone()));
        let walk_json = walk.map(|phase| {
            let progress = crate::depsdev::progress_snapshot().map(|(d, t)| format!("{d}/{t}"));
            serde_json::json!({ "phase": phase, "progress": progress })
        });
        Ok(serde_json::json!({
            "name": self.current_name(),
            "repo_spec": self.repo_spec.read().ok().and_then(|g| g.clone()),
            "version": env!("CARGO_PKG_VERSION"),
            "walk": walk_json,
            "head_sha": head_sha,
            "last_scanned_at": scanned_at,
            "scan_quality": scan_quality,
            "history_current": history_current,
            "total_packages": total_packages,
            "detailed_packages": detailed_packages,
            "ecosystems": ecosystems,
        }))
    }

    /// The as-of dependency graph in cytoscape's elements shape. Public for
    /// the integration tests.
    pub fn graph(
        &self,
        as_of: Option<&str>,
        _depth: Option<&str>,
    ) -> std::io::Result<serde_json::Value> {
        let mut conn = self.connect()?;
        let as_of = graph::resolve_as_of(&mut conn, as_of).map_err(rel_io)?;

        let mut params: BTreeMap<String, Value> = BTreeMap::new();
        params.insert("as_of".into(), Value::String(as_of.clone().into()));
        let pkgs = conn
            .query_with_params(queries::LIVE_PACKAGES, params.clone())
            .map_err(rel_io)?;
        let edges = conn
            .query_with_params(queries::LIVE_DEPENDS_ON, params)
            .map_err(rel_io)?;

        let col =
            |r: &relate::QueryResult, name: &str| r.header.columns.iter().position(|c| c == name);
        let pick = |row: &[Value], i: Option<usize>| -> String {
            i.and_then(|i| row.get(i))
                .and_then(|v| v.as_string().map(str::to_string))
                .unwrap_or_default()
        };
        let pick_int = |row: &[Value], i: Option<usize>| -> i64 {
            i.and_then(|i| row.get(i))
                .and_then(|v| {
                    if let Value::Int(n) = v {
                        Some(*n)
                    } else {
                        None
                    }
                })
                .unwrap_or(0)
        };

        let nodes: Vec<serde_json::Value> = pkgs
            .rows
            .iter()
            .map(|row| {
                // Detailed-mode columns (absent on undetailed graphs →
                // empty/0). The advisories JSON string is parsed server-side
                // into a real array only when there is something in it, so
                // the payload only grows for vulnerable packages.
                let vulns = pick_int(row, col(&pkgs, "vulns"));
                let advisories_raw = pick(row, col(&pkgs, "advisories"));
                let advisories: serde_json::Value = if vulns > 0 && !advisories_raw.is_empty() {
                    serde_json::from_str(&advisories_raw).unwrap_or(serde_json::Value::Null)
                } else {
                    serde_json::Value::Null
                };
                serde_json::json!({
                    "data": {
                        "id": pick(row, col(&pkgs, "purl")),
                        "label": format!("{}{}", pick(row, col(&pkgs, "name")), version_suffix(&pick(row, col(&pkgs, "version")))),
                        "ecosystem": pick(row, col(&pkgs, "ecosystem")),
                        "scope": pick(row, col(&pkgs, "scope")),
                        "manifest": pick(row, col(&pkgs, "manifest")),
                        "added_by": pick(row, col(&pkgs, "added_by")),
                        "added_date": pick(row, col(&pkgs, "added_date")),
                        "requirement": pick(row, col(&pkgs, "requirement")),
                        "vulns": vulns,
                        "license": pick(row, col(&pkgs, "license")),
                        "depsdev_url": pick(row, col(&pkgs, "depsdev_url")),
                        "homepage": pick(row, col(&pkgs, "homepage")),
                        "repository": pick(row, col(&pkgs, "repository")),
                        "advisories": advisories,
                    }
                })
            })
            .collect();
        let edges_json: Vec<serde_json::Value> = edges
            .rows
            .iter()
            .map(|row| {
                serde_json::json!({
                    "data": {
                        "source": pick(row, col(&edges, "from")),
                        "target": pick(row, col(&edges, "to")),
                        "source_kind": pick(row, col(&edges, "source")),
                    }
                })
            })
            .collect();

        Ok(serde_json::json!({
            "as_of": as_of,
            "elements": {"nodes": nodes, "edges": edges_json},
        }))
    }

    fn history(&self, name: Option<&str>) -> std::io::Result<serde_json::Value> {
        let Some(name) = name else {
            return Ok(serde_json::json!({"error": "missing ?name="}));
        };
        let mut conn = self.connect()?;
        let mut params: BTreeMap<String, Value> = BTreeMap::new();
        params.insert("name".into(), Value::String(name.into()));
        let result = conn
            .query_with_params(queries::HISTORY, params)
            .map_err(rel_io)?;
        Ok(query_to_json(&result))
    }

    fn usage(&self, purl: Option<&str>) -> std::io::Result<serde_json::Value> {
        let Some(purl) = purl else {
            return Ok(serde_json::json!({"error": "missing ?purl="}));
        };
        let mut conn = self.connect()?;
        let mut params: BTreeMap<String, Value> = BTreeMap::new();
        params.insert("purl".into(), Value::String(purl.into()));
        let result = conn
            .query_with_params(queries::USAGE, params)
            .map_err(rel_io)?;
        Ok(query_to_json(&result))
    }

    fn diff(&self, from: Option<&str>, to: Option<&str>) -> std::io::Result<serde_json::Value> {
        let (Some(from), Some(to)) = (from, to) else {
            return Ok(serde_json::json!({"error": "missing ?from= and ?to="}));
        };
        let mut conn = self.connect()?;
        let from = graph::resolve_as_of(&mut conn, Some(from)).map_err(rel_io)?;
        let to = graph::resolve_as_of(&mut conn, Some(to)).map_err(rel_io)?;
        let mut params: BTreeMap<String, Value> = BTreeMap::new();
        params.insert("d1".into(), Value::String(from.into()));
        params.insert("d2".into(), Value::String(to.into()));
        let result = conn
            .query_with_params(queries::DIFF, params)
            .map_err(rel_io)?;
        Ok(query_to_json(&result))
    }

    fn commits(&self) -> std::io::Result<serde_json::Value> {
        let mut conn = self.connect()?;
        let result = conn.query(queries::COMMITS).map_err(rel_io)?;
        Ok(query_to_json(&result))
    }

    /// On-demand repo swap (the UI's URL box, server mode): validate the
    /// org/repo, clone-or-refresh it into the cache, scan it fully into its
    /// OWN database file (nothing from two repos ever mixes), and hot-swap
    /// the served database. Loopback-only server, spec-validated — the same
    /// trust level as the read-only console.
    pub fn scan_repo(&self, body: &[u8]) -> std::io::Result<serde_json::Value> {
        let parsed: serde_json::Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return Ok(serde_json::json!({ "error": "missing repo" })),
        };
        let Some(spec) = parsed.get("repo").and_then(|v| v.as_str()) else {
            return Ok(serde_json::json!({ "error": "missing repo" }));
        };
        let (org, repo) = match crate::scan::git::validate_github_spec(spec) {
            Ok(pair) => pair,
            Err(e) => return Ok(serde_json::json!({ "error": e.to_string() })),
        };

        let checkout = match crate::scan::git::fetch_github_repo(spec) {
            Ok(p) => p,
            Err(e) => return Ok(serde_json::json!({ "error": e.to_string() })),
        };
        let scan_out = match crate::scan::run(&checkout, crate::scan::ScanCaps::default()) {
            Ok(o) => o,
            Err(e) => return Ok(serde_json::json!({ "error": e.to_string() })),
        };
        for w in &scan_out.warnings {
            eprintln!("warning: {w}");
        }

        let db_file = ondemand_db_path(&self.db_path, &format!("{org}/{repo}"));
        let new_db = match crate::graph::SbomGraph::open_writable(&db_file) {
            Ok(g) => g,
            Err(e) => return Ok(serde_json::json!({ "error": e.to_string() })),
        };
        if let Err(e) = new_db.write_scan(&scan_out) {
            return Ok(serde_json::json!({ "error": e.to_string() }));
        }

        // hot-swap the served database + remember the spec
        *self.db.write().expect("db lock") = Arc::new(new_db.db);
        if let Ok(mut g) = self.repo_spec.write() {
            *g = Some(format!("{org}/{repo}"));
        }

        eprintln!(
            "on-demand scan: {spec} — {} packages across {} commits (served from {})",
            scan_out.packages.len(),
            scan_out.commits.len(),
            db_file.display()
        );
        Ok(serde_json::json!({
            "ok": true,
            "repo": format!("{org}/{repo}"),
            "packages": scan_out.packages.len(),
            "commits": scan_out.commits.len(),
        }))
    }

    /// Raw read-only Cypher: mutation keywords anywhere in the statement are
    /// refused before the engine sees them, and the query runs inside a
    /// transaction that is always rolled back, so the UI's query box cannot
    /// mutate the graph even if a mutation clause slips past the scan.
    fn raw_query(&self, body: &[u8]) -> std::io::Result<serde_json::Value> {
        let parsed: serde_json::Value = serde_json::from_slice(body)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let cypher = parsed
            .get("cypher")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "missing cypher")
            })?;
        if let Some(banned) = contains_mutation(cypher) {
            return Ok(serde_json::json!({
                "error": format!("read-only endpoint: refusing statements containing {banned}")
            }));
        }
        let mut conn = self.connect()?;
        // Fail closed: if we cannot open a transaction to roll back, do not
        // fall back to autocommit (where a mutation would persist).
        conn.begin().map_err(rel_io)?;
        let outcome = if let Some(params_json) = parsed.get("params") {
            let mut params: BTreeMap<String, Value> = BTreeMap::new();
            if let Some(map) = params_json.as_object() {
                for (k, v) in map {
                    params.insert(k.clone(), json_to_value(v));
                }
            }
            conn.query_with_params(cypher, params)
        } else {
            conn.query(cypher)
        };
        // Roll back whatever the statement did (nothing, for a read) and
        // report the original outcome.
        let rollback = conn.rollback();
        let result = outcome.map_err(rel_io)?;
        rollback.map_err(rel_io)?;
        let mut out = query_to_json(&result);
        out["columns"] = serde_json::Value::Array(
            result
                .header
                .columns
                .iter()
                .map(|c| serde_json::Value::String(c.clone()))
                .collect(),
        );
        out["elements"] = graph_elements_of(&result);
        Ok(out)
    }
}

/// Collect the graph values of a raw-query result into cytoscape elements.
fn graph_elements_of(result: &relate::QueryResult) -> serde_json::Value {
    use relate::{Node, Path, Relationship, Value};

    let mut nodes: Vec<serde_json::Value> = Vec::new();
    let mut edges: Vec<serde_json::Value> = Vec::new();
    let mut seen_nodes = std::collections::BTreeSet::new();
    let mut seen_edges = std::collections::BTreeSet::new();

    fn node_id(id: i64) -> String {
        format!("n{id}")
    }

    fn props_json(props: &relate::PropertyMap) -> serde_json::Value {
        let mut o = serde_json::Map::new();
        for (k, v) in props.iter() {
            o.insert(k.clone(), value_to_json(v));
        }
        serde_json::Value::Object(o)
    }

    fn node_json(n: &Node) -> serde_json::Value {
        let kind = n.labels().first().cloned().unwrap_or_default();
        let prop = |k: &str| {
            n.properties()
                .get(k)
                .and_then(|v| v.as_string().map(str::to_string))
        };
        // The friendliest identity property wins; else the first label.
        let mut label = ["name", "path", "email", "purl", "summary", "title", "sha"]
            .iter()
            .find_map(|k| prop(k))
            .unwrap_or_else(|| {
                if kind.is_empty() {
                    format!("n{}", n.id)
                } else {
                    kind.clone()
                }
            });
        match kind.as_str() {
            "Package" => {
                if let Some(v) = prop("version").filter(|v| !v.is_empty()) {
                    label = format!("{label}@{v}");
                }
            }
            "Commit" => {
                if let Some(sha) = prop("sha") {
                    label = sha.chars().take(8).collect();
                }
            }
            "File" | "Manifest" => {
                // Long paths drown the canvas: show the last two segments
                // (`export/mod.rs`); the full path stays in props.
                let parts: Vec<&str> = label.rsplitn(3, '/').collect();
                if parts.len() == 3 {
                    label = format!("{}/{}", parts[1], parts[0]);
                }
            }
            _ => {}
        }
        serde_json::json!({
            "data": {
                "id": node_id(n.id),
                "label": label,
                "type": "query",
                "kind": kind,
                "labels": n.labels(),
                "ecosystem": if kind == "Package" { prop("ecosystem") } else { None },
                "scope": prop("scope"),
                "purl": prop("purl"),
                // Top-level so the `node[vulns > 0]` style (red triangle)
                // applies to query-drawn packages too, not just the main view.
                "vulns": if kind == "Package" {
                    serde_json::json!(n
                        .properties()
                        .get("vulns")
                        .and_then(|v| if let Value::Int(i) = v { Some(*i) } else { None })
                        .unwrap_or(0))
                } else {
                    serde_json::Value::Null
                },
                "props": props_json(n.properties()),
            }
        })
    }

    fn edge_json(r: &Relationship) -> serde_json::Value {
        serde_json::json!({
            "data": {
                "id": format!("r{}", r.id),
                "source": node_id(r.start),
                "target": node_id(r.end),
                "label": r.rel_type(),
                "source_kind": "query",
                "props": props_json(r.properties()),
            }
        })
    }

    fn push_node(
        n: &Node,
        nodes: &mut Vec<serde_json::Value>,
        seen: &mut std::collections::BTreeSet<String>,
    ) {
        if seen.insert(node_id(n.id)) {
            nodes.push(node_json(n));
        }
    }

    fn push_edge(
        r: &Relationship,
        edges: &mut Vec<serde_json::Value>,
        seen: &mut std::collections::BTreeSet<String>,
    ) {
        if seen.insert(format!("r{}", r.id)) {
            edges.push(edge_json(r));
        }
    }

    fn collect(
        v: &Value,
        nodes: &mut Vec<serde_json::Value>,
        edges: &mut Vec<serde_json::Value>,
        seen_nodes: &mut std::collections::BTreeSet<String>,
        seen_edges: &mut std::collections::BTreeSet<String>,
    ) {
        match v {
            Value::Node(n) => push_node(n, nodes, seen_nodes),
            Value::Relationship(r) => push_edge(r, edges, seen_edges),
            Value::Path(p) => {
                let Path {
                    nodes: pn,
                    rels: pr,
                } = p.as_ref();
                for n in pn {
                    push_node(n, nodes, seen_nodes);
                }
                for r in pr {
                    push_edge(r, edges, seen_edges);
                }
            }
            Value::List(l) => {
                for item in l.iter() {
                    collect(item, nodes, edges, seen_nodes, seen_edges);
                }
            }
            _ => {}
        }
    }

    for row in &result.rows {
        for v in row {
            collect(v, &mut nodes, &mut edges, &mut seen_nodes, &mut seen_edges);
        }
    }
    // Edges must not reference missing endpoints (cytoscape rejects that):
    // stub a node for anything the query didn't return.
    let ids: std::collections::BTreeSet<String> = nodes
        .iter()
        .filter_map(|n| n["data"]["id"].as_str().map(str::to_string))
        .collect();
    for e in &edges {
        for endpoint in ["source", "target"] {
            if let Some(id) = e["data"][endpoint].as_str() {
                if !ids.contains(id) {
                    nodes.push(serde_json::json!({
                        "data": {"id": id, "label": "?", "type": "query", "kind": "", "ecosystem": null, "props": {}}
                    }));
                }
            }
        }
    }
    serde_json::json!({ "nodes": nodes, "edges": edges })
}

fn json_to_value(v: &serde_json::Value) -> Value {
    match v {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else {
                Value::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => Value::String(s.clone().into()),
        serde_json::Value::Array(a) => {
            Value::List(a.iter().map(json_to_value).collect::<Vec<_>>().into())
        }
        serde_json::Value::Object(o) => {
            let mut m = BTreeMap::new();
            for (k, v) in o {
                m.insert(k.clone(), json_to_value(v));
            }
            Value::Map(Arc::new(m.into()))
        }
    }
}

/// Generic QueryResult → JSON rows (named maps).
fn query_to_json(result: &relate::QueryResult) -> serde_json::Value {
    let rows: Vec<serde_json::Value> = result
        .rows
        .iter()
        .map(|row| {
            let mut m = serde_json::Map::new();
            for (i, col) in result.header.columns.iter().enumerate() {
                let v = row.get(i).cloned().unwrap_or(Value::Null);
                m.insert(col.clone(), value_to_json(&v));
            }
            serde_json::Value::Object(m)
        })
        .collect();
    serde_json::json!({ "rows": rows })
}

fn value_to_json(v: &Value) -> serde_json::Value {
    match v {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Int(i) => serde_json::Value::from(*i),
        Value::Float(f) => serde_json::Value::from(*f),
        Value::String(s) => serde_json::Value::String(s.to_string()),
        Value::List(l) => serde_json::Value::Array(l.iter().map(value_to_json).collect()),
        Value::Map(m) => {
            let mut o = serde_json::Map::new();
            for (k, v) in m.iter() {
                o.insert(k.clone(), value_to_json(v));
            }
            serde_json::Value::Object(o)
        }
        Value::Node(n) => {
            let mut o = serde_json::Map::new();
            o.insert("_labels".into(), serde_json::json!(n.labels()));
            for (k, v) in n.properties().iter() {
                o.insert(k.clone(), value_to_json(v));
            }
            serde_json::Value::Object(o)
        }
        Value::Relationship(r) => {
            let mut o = serde_json::Map::new();
            o.insert(
                "_type".into(),
                serde_json::Value::String(r.rel_type().to_string()),
            );
            for (k, v) in r.properties().iter() {
                o.insert(k.clone(), value_to_json(v));
            }
            serde_json::Value::Object(o)
        }
        Value::Path(p) => serde_json::json!({
            "_path_length": p.rels.len(),
            "nodes": p.nodes.iter().map(|n| value_to_json(&Value::Node(n.clone().into()))).collect::<Vec<_>>(),
        }),
        other => serde_json::Value::String(other.to_string()),
    }
}

fn cell(result: &relate::QueryResult, row: usize, col_name: &str) -> String {
    let col = result.header.columns.iter().position(|c| c == col_name);
    result
        .rows
        .get(row)
        .and_then(|r| col.and_then(|i| r.get(i)))
        .and_then(|v| v.as_string().map(str::to_string))
        .unwrap_or_default()
}

fn version_suffix(version: &str) -> String {
    if version.is_empty() {
        String::new()
    } else {
        format!("@{version}")
    }
}

/// The per-repo database file an on-demand scan writes to: a sibling of
/// the original (`bomvoyage.rl` -> `bomvoyage.neo4j_neo4j-java-driver.rl`)
/// — nothing from two repos ever mixes in one store.
fn ondemand_db_path(db_path: &Path, spec: &str) -> PathBuf {
    let sanitized = spec.replace('/', "_");
    let stem = db_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "bomvoyage".into());
    let mut p: PathBuf = db_path.to_path_buf();
    p.set_file_name(format!("{stem}.{sanitized}.rl"));
    p
}

/// Any engine or tool error becomes a 500 with its Display text.
fn rel_io<E: std::fmt::Display>(e: E) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ondemand_db_paths_never_mix_repos() {
        let base = Path::new("/data/bomvoyage.rl");
        assert_eq!(
            ondemand_db_path(base, "neo4j/neo4j-java-driver"),
            Path::new("/data/bomvoyage.neo4j_neo4j-java-driver.rl")
        );
        assert_eq!(
            ondemand_db_path(base, "b33f/BOMvoyage"),
            Path::new("/data/bomvoyage.b33f_BOMvoyage.rl")
        );
        // different repos -> different files; the original is untouched
        assert_ne!(ondemand_db_path(base, "a/b"), ondemand_db_path(base, "c/d"));
        assert_eq!(ondemand_db_path(base, "a/b").parent(), base.parent());
    }

    #[test]
    fn url_decode_percent_plus_and_multibyte() {
        assert_eq!(url_decode("plain"), "plain");
        assert_eq!(url_decode("pkg%3Acargo%2Fserde"), "pkg:cargo/serde");
        assert_eq!(url_decode("a+b"), "a b"); // form-style space
        assert_eq!(
            url_decode("2024-06-01T00%3A00%3A00Z"),
            "2024-06-01T00:00:00Z"
        );
        // multibyte UTF-8 survives
        assert_eq!(url_decode("%C3%A9t%C3%A9"), "été");
        // malformed escapes pass through literally, never panic
        assert_eq!(url_decode("100%"), "100%");
        assert_eq!(url_decode("%ZZ"), "%ZZ");
        assert_eq!(url_decode("%A"), "%A");
    }

    #[test]
    fn query_param_takes_first_value() {
        fn req(query: &str) -> Request {
            Request {
                method: "GET".into(),
                path: "/api/x".into(),
                query: query.to_string(),
                body: Vec::new(),
                headers: Vec::new(),
            }
        }
        assert_eq!(qp(&req("name=serde"), "name").as_deref(), Some("serde"));
        assert_eq!(qp(&req("name=a&name=b"), "name").as_deref(), Some("a"));
        assert_eq!(qp(&req("other=1"), "name"), None);
        assert_eq!(qp(&req(""), "name"), None);
    }

    #[test]
    fn mutation_scan_catches_clauses_after_reads() {
        assert_eq!(
            contains_mutation("MATCH (n:Package) DELETE n"),
            Some("DELETE")
        );
        assert_eq!(
            contains_mutation("MATCH (n) SET n.vulns = 0 RETURN n"),
            Some("SET")
        );
        assert_eq!(
            contains_mutation("WITH 1 AS x CREATE (n:Package)"),
            Some("CREATE")
        );
        assert_eq!(
            contains_mutation("UNWIND [1] AS i MERGE (n:Package)"),
            Some("MERGE")
        );
        assert_eq!(
            contains_mutation("MATCH (n) CALL { CREATE (m) }"),
            Some("CALL")
        );
        assert_eq!(
            contains_mutation("LOAD CSV FROM 'https://evil.example/x.csv' AS r RETURN r"),
            Some("LOAD CSV")
        );
        assert_eq!(
            contains_mutation("FOREACH (x IN [1] | SET x = 2)"),
            Some("FOREACH")
        );
        assert_eq!(
            contains_mutation("MATCH (n) DETACH DELETE n"),
            Some("DETACH")
        );
        assert_eq!(
            contains_mutation("  // comment\n  create (n)"),
            Some("CREATE")
        );
        assert_eq!(
            contains_mutation("/* hidden */ MATCH (n) DROP n"),
            Some("DROP")
        );
        assert_eq!(contains_mutation("DELETE (n)"), Some("DELETE"));
        assert_eq!(contains_mutation("merge (n)"), Some("MERGE"));
        assert_eq!(contains_mutation("MATCH (n:Package) RETURN n"), None);
        assert_eq!(
            contains_mutation("MATCH (n) WHERE n.summary = 'DELETE' RETURN n"),
            None
        );
        assert_eq!(
            contains_mutation("MATCH (n) WHERE n.name = \"create\" RETURN n"),
            None
        );
        assert_eq!(
            contains_mutation("MATCH (n) WHERE n.name = 'it\\'s set' RETURN n"),
            None
        );
        assert_eq!(contains_mutation("MATCH (n:`Delete`) RETURN n"), None);
        assert_eq!(contains_mutation("// DELETE\nMATCH (n) RETURN n"), None);
        assert_eq!(contains_mutation("MATCH (n) RETURN count(n)"), None);
    }

    fn test_api() -> Api {
        let db = relate::Database::open(":memory:").expect("memory db opens");
        Api {
            db: std::sync::RwLock::new(std::sync::Arc::new(db)),
            db_path: PathBuf::from("test.rl"),
            repo_name: "test".into(),
            repo_spec: std::sync::RwLock::new(None),
            walk_phase: None,
        }
    }

    fn seed_package(api: &Api) {
        let mut conn = api.connect().unwrap();
        conn.query("CREATE (n:Package {purl: 'pkg:cargo/serde@1.0.0', vulns: 3})")
            .unwrap();
    }

    fn package_count(api: &Api) -> i64 {
        let mut conn = api.connect().unwrap();
        let result = conn
            .query("MATCH (n:Package) RETURN count(n) AS c")
            .unwrap();
        match result.rows.first().and_then(|r| r.first()) {
            Some(Value::Int(n)) => *n,
            _ => -1,
        }
    }

    #[test]
    fn raw_query_refuses_mutations_after_reads() {
        let api = test_api();
        seed_package(&api);
        for cypher in [
            "MATCH (n:Package) DELETE n",
            "MATCH (n:Package) DETACH DELETE n",
            "MATCH (n:Package) SET n.vulns = 0 RETURN n",
            "MATCH (n:Package) CREATE (m:Package {purl: 'pkg:cargo/evil@1'})",
            "UNWIND [1] AS i MERGE (n:Package {purl: 'pkg:cargo/evil@2'})",
        ] {
            let out = api
                .raw_query(
                    serde_json::json!({ "cypher": cypher })
                        .to_string()
                        .as_bytes(),
                )
                .unwrap();
            assert!(
                out.get("error")
                    .and_then(|e| e.as_str())
                    .unwrap_or("")
                    .starts_with("read-only endpoint"),
                "expected refusal for {cypher:?}, got {out}"
            );
        }
        assert_eq!(package_count(&api), 1);
        let mut conn = api.connect().unwrap();
        let result = conn
            .query("MATCH (n:Package {purl: 'pkg:cargo/serde@1.0.0'}) RETURN n.vulns AS v")
            .unwrap();
        assert_eq!(
            result.rows.first().and_then(|r| r.first()),
            Some(&Value::Int(3))
        );
    }

    #[test]
    fn raw_query_reads_still_work() {
        let api = test_api();
        seed_package(&api);
        let out = api
            .raw_query(
                serde_json::json!({ "cypher": "MATCH (n:Package) RETURN n.purl AS purl" })
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
        assert!(out.get("error").is_none(), "read query failed: {out}");
        assert_eq!(out["rows"][0]["purl"], "pkg:cargo/serde@1.0.0");
        let out = api
            .raw_query(
                serde_json::json!({ "cypher": "MATCH (n:Package) WHERE n.purl = 'pkg:cargo/serde@1.0.0' RETURN n" })
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
        assert!(out.get("error").is_none(), "literal read failed: {out}");
    }
}
