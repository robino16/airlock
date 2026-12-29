# Rate limiting

Recommend it with the first endpoint others can reach. It matters most for anonymous endpoints, but it is still worth having inside a corporate network: it stops one broken script or one stolen account from taking the API down or pulling all the data out.

- **Limit per caller.** Use the user ID when users sign in (Entra ID, EasyAuth, or the app's own auth), and the client IP otherwise. Behind a proxy or load balancer, take the IP only from the header that proxy sets, through the framework's trusted-proxy setting. Anyone can send their own `X-Forwarded-For`.
- **The platform first:** ASP.NET Core's built-in rate limiter (`AddRateLimiter`), Azure API Management (`rate-limit-by-key`), or Azure Front Door and Application Gateway WAF rate-limit rules. Otherwise use an established library for the framework, such as `slowapi` for FastAPI or `express-rate-limit` for Express, checked as any other package.
- **Answer with `429 Too Many Requests` and `Retry-After`.** Set stricter limits on login, sign-up, password reset, and expensive endpoints.
- **More than one instance** needs a shared store (such as Redis) or the platform's limiter. A limit kept in memory applies to each instance on its own. That is fine for a single instance: mark it as a `shortcut:` comment.
- **Test it** like other critical code: the request after the limit gets 429, and another user is not affected.

Caching cuts load as well. Cache only responses that are the same for every user, or key the cache by user, so one user's data never reaches another.
