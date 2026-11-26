# Relay

Password-protected relay: users log in, add a site (e.g. reddit.com) for 1-24 hours, and open it
at `https://reddit-com.YOURDOMAIN/`. Also forwards git clone/pull/push to github.com.

## Requirements
- A home server or VPS with Docker + Docker Compose (outside the network that blocks you)
- A domain you own on Cloudflare (use the bare domain, e.g. `example.com`)
- Cloudflare Tunnel (`cloudflared`) running on that server

## Setup
1. `cp .env.example .env`, then set `RELAY_DOMAIN` and a long random `RELAY_KEY` (`openssl rand -hex 24`).
2. Cloudflare DNS: CNAME `@` and CNAME `*` -> your tunnel (`<tunnel-id>.cfargotunnel.com`, proxied).
3. Tunnel config: two public hostnames, `example.com` and `*.example.com`, both -> `http://localhost:8000`.
   Do not override the Host header.
4. `docker compose up -d --build`
5. Open `https://example.com`, enter the password, add a site.

## Git through the relay
    git config --global http.https://example.com/.extraHeader "X-Relay-Key: YOUR_KEY"
    git clone https://example.com/git/OWNER/REPO.git
Private repos / pushing: use a GitHub token as normal (it is forwarded untouched).

## Notes
- Change `RELAY_KEY` to log everyone out and lock out anyone who shouldn't have access.
- Not supported: WebSockets, passkeys, sites that check `location.host` in JS.
- Check your university's acceptable-use policy before sharing the key.
