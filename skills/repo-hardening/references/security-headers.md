# Security headers and what responses reveal

Rule 13 in Airlock's rules (`RULES.md`). Set headers in one place: the app's middleware, or the proxy or platform in front of it (Front Door, App Gateway, nginx, Static Web Apps). Check what is already set there before adding the same header twice. In existing code, add the missing headers to the project's own middleware, in its style.

## Reveal nothing about the server

- Remove `Server`, `X-Powered-By`, `X-AspNet-Version`, and `X-AspNetMvc-Version`.
- Debug mode, debug toolbars, and framework error pages stay off outside development. A 404 or 500 gets the app's own short body, not the framework's default page.
- API docs (`/docs`, `/openapi.json`, Swagger UI) only when the API is meant for outsiders. Otherwise turn them off in production.
- Health and status endpoints answer `ok`, not versions, environment names, hostnames, or dependency details.
- No version strings, build IDs, or environment names in responses or HTML comments.
- A header the platform adds and the app cannot remove is not a finding to hide: note it, and remove it at the proxy if there is one.

## Default headers

| Header | API | HTML app |
|---|---|---|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | same |
| `X-Content-Type-Options` | `nosniff` | same |
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'` | `default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'` |
| `Referrer-Policy` | `no-referrer` | `strict-origin-when-cross-origin` |
| `Cross-Origin-Opener-Policy` | `same-origin` | same |
| `Cross-Origin-Resource-Policy` | `same-origin` | `same-origin` (`same-site` if other subdomains embed its files) |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` | only what the app uses |
| `Cache-Control` | `no-store` by default; a route that serves public data may set its own | `no-store` on pages with private data |

- **CORS:** list exact origins. Never `*` together with credentials, and never echo back the request's `Origin`.
- **Cookies:** `Secure`, `HttpOnly`, and `SameSite=Lax` or `Strict`.
- Leave out `X-XSS-Protection`; it is obsolete. `frame-ancestors` replaces `X-Frame-Options`, but `X-Frame-Options: DENY` does no harm for old browsers.

**Ask before:**

- An enforcing CSP in an existing HTML app. Ship it as `Content-Security-Policy-Report-Only` first, check the browser console, then enforce. Frameworks that inline scripts, such as Next.js, need nonces.
- `includeSubDomains` when other subdomains may still serve `http`, and `preload` always: both are hard to undo.

**Test it** with one request: the headers are there, and `Server` and `X-Powered-By` are not.

## Per stack

- **FastAPI / Starlette:** a middleware, and `uvicorn --no-server-header` (or `server_header=False`). `FastAPI(docs_url=None, redoc_url=None, openapi_url=None)` in production unless the docs are meant for outsiders.

  ```python
  SECURITY_HEADERS = {
      "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
      "Referrer-Policy": "no-referrer",
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Resource-Policy": "same-origin",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
      "Cache-Control": "no-store",
  }


  @app.middleware("http")
  async def security_headers(request: Request, call_next):  # noqa: ANN001, ANN201 - Starlette's signature
      response = await call_next(request)
      for name, value in SECURITY_HEADERS.items():
          response.headers.setdefault(name, value)  # a route may set its own
      return response
  ```

- **Express:** `helmet` (checked as any other package), and `app.disable("x-powered-by")`.
- **Hono:** the built-in `secureHeaders()` from `hono/secure-headers`.
- **Next.js:** `poweredByHeader: false` and `headers()` in `next.config`.
- **Bun.serve:** set the headers on each `Response`, in the one function that builds them.
- **ASP.NET Core:** `builder.WebHost.ConfigureKestrel(o => o.AddServerHeader = false)`, a small middleware for the headers, `app.UseHsts()`, and `UseExceptionHandler` outside development. On IIS or App Service for Windows, also `removeServerHeader="true"` and `<remove name="X-Powered-By" />` in `web.config`.
- **Azure Functions:** `extensions.http.customHeaders` in `host.json`.
- **Azure Static Web Apps:** `globalHeaders` in `staticwebapp.config.json`.
- **Rust (axum):** `tower-http`'s `SetResponseHeaderLayer::if_not_present`.
- **nginx:** `server_tokens off;`, and `add_header ... always;` for each header.
