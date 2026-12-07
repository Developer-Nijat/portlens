# Contributing

1. Read `docs/ARCHITECTURE.md` and the phase in `docs/ROADMAP.md` you are working on.
2. Keep the layers: Win32 calls only in `portlens-platform` (behind a port trait), SQL only in
   `portlens-storage`, logic in `portlens-engines`, Tauri only in `src-tauri`, and backend
   access in the UI only through `src/lib/ipc.ts`.
3. Never return made-up values. Report unavailable data with a `PL-*` error code or an
   explicit unavailable state.
4. Every `unsafe` block gets a `// SAFETY:` comment.
5. Migrations are append-only; never edit an applied one.
6. Pin new dependencies exactly and justify them in the PR.
7. Run `npm run verify` and `npm run build:dev` before opening a PR.
8. Do not use the long dash characters (U+2013, U+2014) anywhere; use "-".
