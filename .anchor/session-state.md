# Session state (auto-saved — last known reality)

_Updated: 2026-12-07 23:29:02_  ·  branch: `feature/productionize-tier0`

## Uncommitted changes
```
 M .DS_Store
 M ai-gateway-example/package.json
 M pnpm-lock.yaml
?? .anchor/
?? .vscode/
?? ai-gateway-example/package-lock.json
```

Diff stat:
```
 .DS_Store                       | Bin 8196 -> 14340 bytes
 ai-gateway-example/package.json |   5 +++--
 pnpm-lock.yaml                  |  15 +++++++++++++++
 3 files changed, 18 insertions(+), 2 deletions(-)
```

## Recent commits
```
1de32a3e Use Qwen3 4B Instruct for the local model (256k native context)
5416d520 Add opt-in local Ollama provider for free demos
ce0abc07 Use the provider's key when a saved model has no stored key
9489235a Show API errors instead of silently falling back to demo data
bf5b1f58 Lock down dev stack: loopback-only ports, Redis and Postgres passwords from .env
30f2b3ee Add pnpm workspace lockfile
5d6d824d Add tests, XBEN benchmark harness and CI workflows
d7d3178a Update web dashboard settings, API proxy and assets
```

## Resume
Read `memory/HANDOFF.md` for intent/next-step, then reconcile against the diff above. If HANDOFF.md is older than this checkpoint, trust the diff.
