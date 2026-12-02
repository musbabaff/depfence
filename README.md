<p align="center">
  <img src="./assets/banner.svg" alt="depfence banner" width="100%" />
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@musbabaff/depfence"><img src="https://img.shields.io/npm/v/%40musbabaff%2Fdepfence.svg" alt="npm version" /></a>
  <a href="https://www.npmjs.com/package/@musbabaff/depfence"><img src="https://img.shields.io/npm/dm/%40musbabaff%2Fdepfence.svg" alt="npm downloads" /></a>
  <a href="https://github.com/musbabaff/depfence/actions/workflows/ci.yml"><img src="https://github.com/musbabaff/depfence/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen.svg" alt="Node >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-success.svg" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/SARIF-2.1.0-orange.svg" alt="SARIF 2.1.0" />
</p>

**depfence** is a zero-dependency supply-chain capability diff and package permission auditor for npm & pnpm dependencies.

Dependabot and Renovate tell you `tiny-math` bumped from `1.0.0` to `1.0.1` — **they don't tell you that `1.0.1` suddenly added a `postinstall` script that reads `process.env` and calls `fetch()`.** `depfence` catches privilege escalations automatically before you merge.

---

## What Capabilities Does depfence Track?

| Capability | Risk Weight | Examples Detected |
| :--- | :---: | :--- |
| `lifecycle-script` | +35 | `preinstall`, `install`, `postinstall`, `prepare`, `preuninstall`, `postuninstall` |
| `obfuscation` | +30 | High-entropy payload blobs, hex-escaped bursts (`\xNN...`), base64 + `eval`/`exec` |
| `child-process` | +25 | `node:child_process`, `execSync`, `spawn`, `execFile` |
| `dynamic-code` | +25 | `eval()`, `new Function()`, `node:vm`, `vm.runIn*` |
| `native-addon` | +20 | `.node`, `.wasm`, `.so`, `.dll`, `binding.gyp`, `gypfile: true` |
| `network` | +18 | `fetch()`, `http`/`https`, `net`, `tls`, `dns`, `WebSocket`, `undici`, `axios` |
| `filesystem-write` | +14 | `writeFile`, `rmSync`, `unlink`, `chmod`, `createWriteStream` |
| `env-access` | +10 | `process.env` reads |
| `filesystem-read` | +5 | `readFile`, `readdir`, `createReadStream` |

> **Compound Risk Amplifiers:** Combining `lifecycle-script` + (`network` or `child-process`) adds **+20**, and combining `env-access` + `network` adds **+15** (classic credential-exfiltration signature). Comments are stripped before matching to avoid false positives.

---

## Quick Start

```bash
# Diff two versions of ANY npm package directly from the registry (zero install needed!)
npx @musbabaff/depfence diff-npm chalk 4.1.2 5.3.0 --format markdown

# Audit your local node_modules and fail CI on critical findings
npx @musbabaff/depfence audit . --fail-on critical

# Export SARIF 2.1.0 for GitHub Code Scanning Alerts
npx @musbabaff/depfence audit . --format sarif --output depfence.sarif

# Diff two local directories (great for vendored packages or tarballs)
npx @musbabaff/depfence diff ./old-pkg ./new-pkg --fail-on-escalation
```

---

## GitHub Action

Drop `depfence` directly into `.github/workflows/supply-chain.yml`:

```yaml
name: Supply-Chain Audit
on: [pull_request]

jobs:
  depfence:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm ci --ignore-scripts
      - uses: musbabaff/depfence@v0.1.0
        with:
          directory: "."
          fail-on: "critical"
          format: "sarif"
          output: "depfence.sarif"
```

---

## Architecture

```mermaid
flowchart LR
    Target["Local Package / node_modules / npm Registry .tgz"] --> Extract["Zero-Dep POSIX Tar Extractor"]
    Extract --> Scan["Comment-Aware Static Capability Scanner"]
    Scan --> Score["Risk Scorer & Combo Amplifiers (0-100)"]
    Score --> Diff["Capability Diff Engine (v1 vs v2)"]
    Diff --> Out["Terminal / Markdown PR Comment / JSON / SARIF 2.1.0"]
```

---

## Programmatic SDK

```ts
import { analyzePackageDir, analyzeNpmVersion, diffPackageReports, formatDiffMarkdown } from "@musbabaff/depfence";

const v1 = await analyzeNpmVersion("left-pad", "1.2.0");
const v2 = await analyzeNpmVersion("left-pad", "1.3.0");
const diff = diffPackageReports(v1, v2);

if (diff.escalated) {
  console.log(formatDiffMarkdown(diff));
}
```

---

## Contributing

Help expand capability detectors, lockfile diffing (`pnpm-lock.yaml`, `yarn.lock`, `bun.lock`), and ecosystem analyzers! See [CONTRIBUTING.md](./CONTRIBUTING.md) and [`good first issue`](https://github.com/musbabaff/depfence/labels/good%20first%20issue).

## License

MIT © [musbabaff](https://github.com/musbabaff)
