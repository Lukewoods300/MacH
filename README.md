# MacH

**A macOS health and inventory scanner with a built-in redaction engine — generate a full machine report you can actually share.**

<!-- Screenshot or sample output: save as docs/screenshot.png, then uncomment the next line -->
<!-- ![MacH report](docs/screenshot.png) -->

MacH inspects the machine across hardware/OS, installed applications, browser extensions, persistence items, listening ports and network exposure, code signing, dev environment, and security posture — then renders Markdown and JSON reports. The redaction engine strips personal paths and identifiers before output, so a report can go to a support thread, a forum, or an AI assistant without leaking your filesystem.

## Features

- Modular inspection engine — each check is an independent module
- Redaction engine applied to every report by default
- Markdown + JSON reporters, snapshot support for diffing over time
- Safe command runner: read-only inspection, no mutation of the system

## Build and test

```bash
./build.sh
./test.sh
```

Or with SwiftPM directly: `swift build` / `swift run MacHealthTests`. The tests are a plain executable, so `swift test` does not run them.

## Docs

- [Install](docs/INSTALL.md)
- [Usage](docs/USAGE.md)
- [Limitations](docs/LIMITATIONS.md)
- [Security audit](docs/SECURITY_AUDIT.md)

Personal project, in active use.

## License

[MIT](LICENSE)
