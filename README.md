# Mono Studio Extension Registry

Public package registry hosting immutable `.msxt` extension releases and content-addressed WebP icons served via pinned jsDelivr CDN URLs for **Mono Studio**.

- **Releases**: Tagged as `<publisher>.<id>@<version>` with immutable asset `<publisher>.<id>-<version>.msxt`.
- **Icons**: Stored under `icons/by-hash/<sha256-16>-{128,512}.webp` and served via pinned jsDelivr commit-SHA URLs.
- **Automation**: Managed exclusively by GitHub Actions dispatched from the Mono Studio Marketplace Gateway. Direct manual pushes to `main` are discouraged.

For publishing instructions, security guarantees, and policies, see [Mono Studio Docs](https://monostudio-code.vercel.app/docs/build/build-package-publish).
