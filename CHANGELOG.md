# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-02

### Added
- Comment-aware static capability analyzer (`analyzePackageDir`, `auditNodeModules`) covering lifecycle scripts, child_process, network, filesystem writes/reads, env access, dynamic code execution, native addons, and obfuscation/high-entropy payloads.
- Version capability diff engine (`diffPackageReports`) with escalation detection, Markdown PR comment formatting, and SARIF 2.1.0 output.
- Zero-dependency POSIX ustar tar extractor (`analyzeNpmVersion`) for live `depfence diff-npm <pkg> <from> <to>` comparisons directly from the npm registry.
- Composite GitHub Action (`action.yml`) and CLI (`inspect`, `audit`, `diff`, `diff-npm`).
