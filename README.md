# froxprox
Node 18+ server-side rewriting proxy. No dependencies, no iframes inside the proxy itself. Per-session cookie jar for logins.

    npm start   # http://localhost:8080
    npm test

## Put it on GitHub
GitHub Pages is static-only and cannot run this server. Push the repo, then run it with one of:
1. **Codespaces**: Code > Codespaces > Create. `.devcontainer` starts it and forwards port 8080 (set the port to Public to share).
2. **Render**: New > Blueprint > pick the repo (`render.yaml` + `Dockerfile`). Free tier works.
3. **Any Docker host** (Fly.io, Railway, Cloud Run): `docker build -t froxprox . && docker run -p 8080:8080 froxprox`.

GitHub Actions (`.github/workflows/ci.yml`) runs the tests on every push.

## Embedding on another site
Add to any page (see `embed-example.html`):

    <script src="https://YOUR-APP/embed.js" data-height="650px"></script>

Options: `data-target="https://example.com"` to open a site directly, `data-mount="elementId"`.
With `EMBED=1` (set in render.yaml) and HTTPS, the session cookie uses SameSite=None; Secure; Partitioned so logins still work when embedded cross-site.
