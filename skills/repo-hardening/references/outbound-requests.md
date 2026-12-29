# Outbound requests

This covers what the app sends: its HTTP calls, webhooks, and the remote MCP servers it connects to. It does not cover the agent's own web searches.

The aim is one checked path. Every request goes through one function or client, and that one place:

1. Allows only listed hosts, by **exact** host name from the parsed URL. Never use `in`, `startswith`, `endswith`, or a regex: `api.example.com.evil.io`, `evilapi.example.com`, and `https://api.example.com@evil.io` all get past those.
2. Requires `https`. Allow `http` only for `localhost`, `127.0.0.1`, or `::1`, and only when that host is on the list, so a production list without localhost refuses it.
3. Checks every redirect the same way, or refuses redirects. Most clients follow redirects by default, which skips a check made only at the start.
4. Logs each request and its result under one ref, such as `[3f9a1c2e] -> GET api.example.com/users/[REDACTED]` and `[3f9a1c2e] <- 200 OK (85 ms)`.

The format is the team's choice: text lines, structured fields for App Insights, or the trace ID OpenTelemetry already gives. What the log must hold and leave out is not:

- **Must hold:** a ref per request, the method, the host and path, and the status or the failure, such as a timeout. Log blocked requests as a warning. Duration is worth adding.
- **Must leave out:** the query, IDs and tokens in the path (mask them), header values (log the names only), and anything from the body that the caller did not name (`log_fields`), so new fields stay out by default.

If OpenTelemetry already records outgoing calls, check that it leaves out the query before relying on it.

**Quiet the HTTP libraries' own logs.** The wrapper logs what the app sends; the libraries underneath often log the same request again, with less care. `httpx` logs every request at INFO with the full URL, query included. urllib3 (under `requests`) and httpcore log at DEBUG, and the Azure SDK logs each request and its headers at INFO. Suggest raising them where logging is set up, once, so the log keeps only what the app controls. It is the team's choice:

```python
for name in ("httpx", "httpcore", "urllib3", "azure.core.pipeline.policies.http_logging_policy"):
    logging.getLogger(name).setLevel(logging.WARNING)
```

The check matters most for URLs that are not fixed in the source: user input, LLM output, a next-page link from a server, or config.

Use the shape that fits the project: a function in a script, a client class in a layered app. Use the existing logger; App Insights or a file handler picks the lines up. Keep the hosts as a constant at the top for a script; read them from an environment variable when they differ per environment, and add it to `.env.example`.

## Python

With no request code yet, start from [outbound.py](../templates/outbound.py). It uses only the standard library, so it also fits a one-file script, and [test_outbound.py](../test_outbound.py) shows what it must refuse; recommend those tests too.

If the project uses `requests` or `httpx`, keep its client and put the same check in front of it:

- `requests`: call `check_url` first and pass `allow_redirects=False`. To follow a redirect, check `response.headers["Location"]` with `check_url` before sending again.
- `httpx`: `httpx.Client(event_hooks={"request": [lambda r: check_url(str(r.url))]})`. The request hook runs for every redirect too.

## TypeScript

```ts
const ALLOWED_HOSTS = new Set(["api.example.com"]); // or from build config, per environment
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function checkUrl(url: string | URL, allowed: Set<string> = ALLOWED_HOSTS): URL {
  const u = new URL(url, globalThis.location?.href);
  if (u.username || u.password) throw new Error("credentials in the URL");
  if (!allowed.has(u.hostname)) throw new Error(`host not allowed: ${u.hostname}`);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && LOCAL_HOSTS.has(u.hostname)))
    throw new Error(`https required: ${u.protocol}//${u.hostname}`);
  return u;
}

export async function safeFetch(
  url: string | URL,
  init: RequestInit = {},
  { secrets = [], logFields = {} }: { secrets?: string[]; logFields?: Record<string, unknown> } = {},
): Promise<Response> {
  const u = checkUrl(url);
  const ref = crypto.randomUUID().slice(0, 8);
  const shown = secrets.reduce((text, s) => (s ? text.replaceAll(s, "[REDACTED]") : text), u.host + u.pathname);
  const method = init.method ?? "GET";
  console.info(`[${ref}] -> ${method} ${shown}`, { headers: Object.keys(Object.fromEntries(new Headers(init.headers))), fields: logFields });
  const start = performance.now();
  const response = await fetch(u, { ...init, redirect: "error" }); // shortcut: refuses all redirects; in Node use "manual" and checkUrl the Location if one is needed
  console.info(`[${ref}] <- ${response.status} ${response.statusText} (${Math.round(performance.now() - start)} ms)`);
  return response;
}
```

On a server, use the project's logger instead of `console`. In a browser, a relative URL resolves to the page's own host, so list that host as well.

**Browsers have an allow-list built in:** the `connect-src` directive of a Content Security Policy. The browser then refuses `fetch`, XHR, WebSocket, and EventSource calls, and their redirects, to any host not listed, including calls from code that skips the wrapper. Set it as a response header where the frontend is served, or as a `<meta http-equiv="Content-Security-Policy">` tag in `index.html`:

```text
Content-Security-Policy: connect-src 'self' https://api.example.com
```

Use both: CSP is the hard limit in the browser, and the wrapper gives the log and a clear error.

## Keep it the only path

Use the project's linter where it has one:

```toml
# Ruff
[tool.ruff.lint]
extend-select = ["TID251"]

[tool.ruff.lint.flake8-tidy-imports.banned-api]
"requests".msg = "Send requests through app/outbound.py"
"httpx".msg = "Send requests through app/outbound.py"
"urllib.request".msg = "Send requests through app/outbound.py"

[tool.ruff.lint.per-file-ignores]
"app/outbound.py" = ["TID251"]
```

```js
// ESLint; Biome has noRestrictedGlobals and noRestrictedImports
rules: {
  "no-restricted-globals": ["error", { name: "fetch", message: "Use safeFetch" }],
  "no-restricted-imports": ["error", { paths: [{ name: "axios", message: "Use safeFetch" }] }],
},
// and an override that turns both off for the wrapper file
```

Without a linter, add a test:

```python
import pathlib, re

def test_only_the_wrapper_sends_requests() -> None:
    pattern = re.compile(r"^\s*(import|from)\s+(requests|httpx|urllib\.request)\b", re.M)
    found = [p for p in pathlib.Path("app").rglob("*.py") if p.name != "outbound.py" and pattern.search(p.read_text("utf-8"))]
    assert not found, found
```

## Existing projects

Look for a wrapper, an allow-list, https checks, and request logging. If the project has them, use them and record the wrapper under "Airlock". If it calls HTTP directly, ask once whether to move those calls behind a wrapper; it is its own part, like a migration. Record the answer either way:

```markdown
Outbound: app/outbound.py (ALLOWED_HOSTS from env)
```
