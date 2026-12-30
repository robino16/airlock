# Error handling

The team's pattern wins. This is the default when there is none, mostly for APIs and backends. Scripts need "assume logs can leak" and recommended points 1 and 2. "Callers never see internals" applies to code that answers someone else, such as an API, a web app, or a bot.

## Always: assume logs can leak

Logs get copied to tools, tickets, screenshots, and chats. Write every log line and error message as if it were published:

- No secrets, tokens, passwords, connection strings, or environment values
- No personal data (names, emails, addresses, document content) and no raw user input. Technical IDs, counts, sizes, status codes, and error codes are fine. This is GDPR data minimisation.
- No full URLs with queries, request bodies, or headers. A library's `str(e)` can contain them; when in doubt, log your own message and the cause's type and code.

The same goes for exception messages, since they end up in logs.

## Always: callers never see internals

Only a message written for the caller reaches it: one mapped from the error type (`{QuotaExceededError: "You have used this month's quota"}`), or one the code marks as public (a `PublicError`, or `public_message=`). Everything else gets a generic message. Give the caller a ref; the log has the details under the same ref.

## Recommended

1. **Log each error once,** where it is handled: a global handler, or the place that decides to skip or retry. Lower down, add context and raise again (`raise ... from e`).
2. **Give enough context to fix it in one go:** what was being done, on which item (document ID, page, tenant), and what the other side said (status, error code, correlation ID). Read the library's or service's error types and codes first. Before calling it done, read the log line you would get and ask whether it tells you what failed, where, and why.
3. **A clear message, not a stack trace, for expected errors.** Use `log.error` or `log.warning` with the message and its causes. Keep the stack trace for unexpected errors at the top-level handler, and cut it to the last frames (below).
4. **Keep the log readable.** For an error repeated across many items, log the first few and a summary at the end.
5. **Fail closed.** An error in auth or a permission check denies access; it never falls through to allow.

Use explicit error types where the caller acts on them (`ImageTooLargeError(InvalidImageError)`), not one per message.

## The two worst patterns

- **Log and raise again** (`log.exception(...)`, then `raise`). The same error shows up several times, looks like several failures, and every copy is another chance to leak data.
- **Catch everything and say nothing** (`except Exception: log.error("error")`). The error is gone, and the log does not say what, where, or why.

## Python

```python
class AppError(Exception):
    """Message and details for the log. Both must be safe to publish."""

    def __init__(self, message: str, **details: object) -> None:
        super().__init__(message)
        self.details = details


class PublicError(AppError):
    """Its message is written for the caller and may be returned as it is."""


class TokenError(AppError): ...


def get_token(tenant_id: str) -> str:
    try:
        with safe_request("POST", TOKEN_URL, data=form) as response:
            return json.load(response)["access_token"]
    except urllib.error.HTTPError as e:
        body = json.load(e)  # Entra returns error, error_codes and correlation_id; never the token
        raise TokenError(
            "Failed to retrieve access token",
            tenant=tenant_id, status=e.code, error=body.get("error"), correlation_id=body.get("correlation_id"),
        ) from e
```

The handler logs once. Expected errors get the message and their causes; unexpected ones also get a short stack trace. FastAPI, as an example:

```python
def causes(exc: BaseException) -> str:
    """TokenError: Failed to retrieve access token <- HTTPError: HTTP Error 400: Bad Request"""
    parts: list[str] = []
    current: BaseException | None = exc
    while current is not None and len(parts) < 5:
        parts.append(f"{type(current).__name__}: {str(current)[:300]}")
        current = current.__cause__ or current.__context__
    return " <- ".join(parts)


@app.exception_handler(Exception)
async def handle_error(request: Request, exc: Exception) -> JSONResponse:
    ref = uuid.uuid4().hex[:8]
    where = f"[{ref}] {request.method} {request.url.path}"
    if isinstance(exc, AppError):
        log.error("%s failed: %s %s", where, causes(exc), exc.details)
    else:
        log.error("%s failed: %s", where, causes(exc), exc_info=exc)  # unexpected: show where
    message = str(exc) if isinstance(exc, PublicError) else "Something went wrong"
    return JSONResponse({"error": message, "ref": ref}, status_code=400 if isinstance(exc, PublicError) else 500)


class ShortTracebacks(logging.Formatter):
    def formatException(self, ei) -> str:  # noqa: ANN001 - logging's signature
        return "".join(traceback.format_exception(*ei, limit=-15))  # the 15 frames nearest the error
```

Repeated errors, logged once each up to a limit, then summed up:

```python
skipped: Counter[str] = Counter()
for image in document.images:
    try:
        parse(image)
    except InvalidImageError as e:
        skipped[type(e).__name__] += 1
        if skipped.total() <= 5:
            log.warning("Skipped image %s on page %s: %s %s", image.id, image.page, e, e.details)
if skipped:
    log.warning("Skipped %d images in document %s: %s", skipped.total(), document.id, dict(skipped))
```

In a quick script, letting the error end the script, or one `log.exception` at the entry point, is enough.

Other languages have the same tool: `new Error("Failed to retrieve access token", { cause: e })` in TypeScript, `throw new TokenException("...", e)` in C#, and `.context("Failed to retrieve access token")` with `anyhow` in Rust.

## Traps

- Error trackers and traceback printers that capture **local variables** put secrets and personal data in the log. Turn that off in production.
- A framework's debug mode returns stack traces to the caller. Make sure it is off outside development.
