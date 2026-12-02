# Contributing to depfence

Thank you for helping secure the JavaScript supply chain!

## Local Development

```bash
git clone https://github.com/musbabaff/depfence.git
cd depfence
pnpm install
pnpm verify
```

## Pull Request Checklist

- [ ] `pnpm verify` passes locally
- [ ] Zero runtime dependencies added
- [ ] Include both positive detection tests AND false-positive regression tests
- [ ] Conventional commit messages (`feat:`, `fix:`, `docs:`, `test:`)
