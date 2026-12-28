---
description: Preview and write a GitHub Actions workflow for supadrift
argument-hint: [--force]
allowed-tools: Bash, Read, Glob
---

Generate a least-privilege GitHub Actions workflow for this repository. Do not write any file until the user confirms.

1. Run the dry-run preview with the bundled CLI. Never use a package runner:

```bash
node "${CLAUDE_PLUGIN_ROOT}/bin/supadrift.js" init --dry-run
```

2. Show the generated YAML to the user. Point out `permissions`, the pinned action SHAs, and the migrations path.
3. Ask the user to confirm writing `.github/workflows/supadrift.yml`.
4. If the user declines, stop. Do not create or modify the workflow file.
5. If the user confirms, write the file with the bundled CLI:

```bash
node "${CLAUDE_PLUGIN_ROOT}/bin/supadrift.js" init
```

If `.github/workflows/supadrift.yml` already exists, the write is refused unless the user asked to overwrite. Only then re-run with `--force`:

```bash
node "${CLAUDE_PLUGIN_ROOT}/bin/supadrift.js" init --force
```

6. Report the path that was written, or that nothing was written.
