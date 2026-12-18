# Contributing to Open Grok Bot

Thank you for considering contributing to Open Grok Bot!

## Development Setup

```bash
git clone https://github.com/Sam-Joshua-S/open-grok-bot.git
cd open-grok-bot
make install
make check
```

## Pull Request Checklist

1. Add or update unit/integration tests covering your changes.
2. Ensure `ruff check .`, `ruff format --check .`, `mypy src`, and `pytest` all pass cleanly.
3. Keep changes focused and well-typed (Python 3.11+, `mypy --strict`).
4. Never commit secrets, tokens, or local `.env` / SQLite database files.
