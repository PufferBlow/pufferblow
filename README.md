<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PufferBlow/spines/main/assets/logo/pufferblow-mono/svg/pufferblow-mono-white.svg">
  <img src="https://raw.githubusercontent.com/PufferBlow/spines/main/assets/logo/pufferblow-mono/svg/pufferblow-mono-black.svg" width="120" alt="Pufferblow logo" />
</picture>

# Pufferblow

**A self-hosted, open-source community platform built for privacy and control.**

> **Note:** The project is currently in beta. Breaking changes may occur before v0.1.0. Read the [roadmap](docs/roadmap.md) before deploying — it spells out what is implemented today and what is not (encrypted channels, account recovery, group DMs, channel federation and more).

</div>

---

## What is Pufferblow?

Pufferblow is a self-hosted platform for building online communities — think of it as a privacy-respecting, open-source alternative to Discord or Guilded that you fully own and operate.

You host the server on your own machine or VPS. You control the data, the rules, and the people. No third-party company can read your messages, sell your data, or shut down your community.

Key properties:

- **Self-hosted** — runs on any Linux machine or VPS; no cloud dependency
- **Encrypted direct messages** — DMs and their files are end-to-end encrypted, also between servers ([how](docs/developer/encrypted-messages.md)); channel messages are encrypted in the database with keys the server holds
- **Federated** — instances can connect to each other via ActivityPub, so communities on separate servers can interact
- **Role-based** — a fine-grained privilege system lets you delegate moderation, file management, channel control, and more
- **Voice-capable** — integrated WebRTC voice and screen share through the companion `media-sfu` service
- **Extensible** — a REST API and official Python SDK (`pypufferblow`) let you build bots and integrations

---

## Project Layout

Pufferblow is made up of four repositories that work together:

| Repository | Language | Role |
|---|---|---|
| **[pufferblow](https://github.com/PufferBlow/pufferblow)** | Python / FastAPI | Control plane — REST API, auth, storage, federation |
| **[client](https://github.com/PufferBlow/client)** | TypeScript / React / Electron | Desktop and web client |
| **[media-sfu](https://github.com/PufferBlow/media-sfu)** | Go / Pion WebRTC | Media plane — WebRTC voice forwarding |
| **[pypufferblow](https://github.com/PufferBlow/pypufferblow)** | Python | Official SDK and bot framework |

---

## Quick start

The supported way to run a server is the Docker Compose stack:

```bash
git clone https://github.com/PufferBlow/pufferblow.git
cd pufferblow
cp .env.server.example .env   # then replace every change-me value
docker compose --env-file .env -f docker-compose.prod.server.yml up -d --build
```

[Install your own server](docs/user/install.md) walks through each step, including running from source with Python
3.11.5 or later and PostgreSQL 14 or later. The server does not terminate TLS, so put a reverse proxy in front of it.

---

## Documentation

| Doc | Purpose |
|---|---|
| [Install](docs/user/install.md) | From nothing to a running server. |
| [Operator guide](docs/operator/index.md) | Docker, CLI, configuration, backups, federation. |
| [Developer guide](docs/developer/index.md) | Architecture, API reference, SDK and client. |
| [Roadmap](docs/roadmap.md) | What is implemented, what has gaps, and what comes before v0.1.0. |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability. |

A running server also serves interactive API documentation at `/docs`.

---

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=PufferBlow/pufferblow,PufferBlow/client,PufferBlow/media-sfu,PufferBlow/pypufferblow&type=Date)](https://star-history.com/#PufferBlow/pufferblow&PufferBlow/client&PufferBlow/media-sfu&PufferBlow/pypufferblow&Date)

---

## Contributing

Contributions are welcome. Please open an issue before starting work on a non-trivial change so we can discuss approach.

1. Fork the repository
2. Create a branch: `git checkout -b feature/your-feature`
3. Commit your changes: `git commit -m "feat: describe the change"`
4. Open a pull request against `main`

---

## License

Pufferblow is released under the [GNU General Public License v3.0](LICENSE).
