# Distribution plan

Work through the steps in order. Items marked "verify" depend on a third party and were not tested.

## Repository metadata

Description:

> Local proxy that keeps any security testing tool inside the authorised scope, holds its session and logs every request.

Topics: `security`, `security-tools`, `pentesting`, `penetration-testing`, `authorized-testing`, `proxy`, `http-proxy`, `https-proxy`, `scope`, `rate-limiting`, `audit-log`, `har`, `ai-agents`, `cli`, `nodejs`, `typescript`

## 1. Make the repository public

npm does not generate provenance for private repositories, and `release.yml` publishes with `--provenance`.

- [ ] Check the history for anything that should not be public
- [ ] Settings > General > Change visibility
- [ ] Enable private vulnerability reporting (SECURITY.md points to it)

## 2. npm

- [ ] `npm view scopetether` still returns "not found" (it did on 2026-12-27)
- [ ] GitHub: Settings > Environments, create `npm`; add a short-lived npm token as the secret `NPM_TOKEN` for the first release
- [ ] After the first release: npmjs.com > package settings > trusted publisher: owner `UjwalAKrishna`, repository `scopetether`, workflow `release.yml`, environment `npm`. Then delete the secret and revoke the token

## 3. Release v1.0.0

- [ ] Put the release date in `CHANGELOG.md`
- [ ] Merge `develop` into `main` through a pull request
- [ ] Tag `main` with `v1.0.0` and push the tag; `release.yml` publishes to npm and creates the GitHub Release
- [ ] In an empty directory, run `npx scopetether --version`

## 4. Cloudflare Pages

- [ ] `npx wrangler pages project create scopetether --production-branch main`
- [ ] `npx wrangler pages deploy website --project-name scopetether`
- [ ] Check that the address is `https://scopetether.pages.dev`. If it is not, replace the URL in `website/`, `package.json`, `scripts/demo/capture.mjs` and re-record the demo
- [ ] Set the repository homepage and upload `assets/og-preview.png` as the social preview

## 5. Before announcing

- [ ] Try it with nuclei, sqlmap and ffuf against a deliberately vulnerable app on your own machine. The README says these are untested; update it with what you find
- [ ] Have someone else read the scope matching code

## 6. Announce

Use `launch-pack.md`. One channel at a time, and stay around to answer. Every post must say that it is for authorised testing and that it is a proxy, not a sandbox.
