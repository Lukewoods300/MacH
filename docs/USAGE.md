# Usage Guide — Mac Health Inspector

## CLI Commands
```bash
# Run all safe, available inspection modules
./build/mac-health scan

# Run specific modules
./build/mac-health scan --module applications
./build/mac-health scan --module security --module persistence
./build/mac-health scan --module minecraft

# Generate an AI-ready redacted report and preview it in the terminal
./build/mac-health scan --ai-ready --preview

# Write reports to an explicit destination
./build/mac-health scan --ai-ready --output ~/Desktop/mac-health-report

# Compare the latest two historical snapshots (redacted; add --private for real values)
./build/mac-health compare

# Print Markdown report from the latest snapshot
./build/mac-health report --ai-ready

# Disable ANSI colors (also respects NO_COLOR=1)
./build/mac-health scan --no-color
```

## SwiftUI Viewer (DORFic)
Launch the native companion `.app` bundle:
```bash
open ./build/MacHealthViewer.app
```
Click **RUN INSPECTION** (Command-R) to execute all modules locally and inspect telemetry, security posture, applications, persistence, network listeners, findings, and the AI-ready redacted Markdown preview. **COPY AI REPORT** in the top bar copies the redacted Markdown from any view.

The banner art, margin micro-text and rail sketch are decorative. They are generated locally from fixed seeds and never contain report data.

## Default Storage Locations
All reports, snapshots, logs, and optional configuration (`config.json`) are stored locally under:
`~/Library/Application Support/MacHealthInspector/`
