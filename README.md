# <img src="https://raw.githubusercontent.com/imazen/winarm-cpufeatures/main/assets/icon.svg" width="32" height="32" align="absmiddle" alt=""> winarm-cpufeatures

<!-- crates.io:skip-start -->
[![CI](https://img.shields.io/github/actions/workflow/status/imazen/winarm-cpufeatures/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/imazen/winarm-cpufeatures/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/winarm-cpufeatures?style=flat-square)](https://crates.io/crates/winarm-cpufeatures)
[![MSRV](https://img.shields.io/badge/MSRV-1.85-52525b?style=flat-square)](https://github.com/imazen/winarm-cpufeatures/blob/main/Cargo.toml)
[![crates.io downloads](https://img.shields.io/crates/d/winarm-cpufeatures?style=flat-square)](https://crates.io/crates/winarm-cpufeatures)
<!-- crates.io:skip-end -->

<a href="#license--support">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://www.imazen.io/badges/winarm-cpufeatures-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://www.imazen.io/badges/winarm-cpufeatures-light.svg">
    <img alt="Imazen-Supported winarm-cpufeatures spec plate" src="https://www.imazen.io/badges/winarm-cpufeatures.svg">
  </picture>
</a>

AArch64 CPU feature detection that fills the Windows-on-ARM gap in `std::arch::is_aarch64_feature_detected!`.

## The gap

On Windows aarch64, std's `is_aarch64_feature_detected!` is a thin wrapper around `IsProcessorFeaturePresent`. As of stable Rust 1.85 it only wires ~10 features. On Windows ARM hardware these all report `false` despite being physically present:

```
rdm, fp16, fhm, fcma, bf16, i8mm, frintts, sha3, sha512, sm4,
rcpc2, rcpc3, paca, pacg, flagm, flagm2, dpb, dpb2, lse2, lse128,
sve, sve2, sve2-aes, sve2-bitperm, sve2-sha3, sve2-sm4, sve2p1,
sve-b16b16, sme, sme2, sme2p1, ...
```

[rust-lang/rust#155856](https://github.com/rust-lang/rust/pull/155856) closes 8 of those. The remaining ~25 (the registry-decoded ones — `paca`, `bti`, `dpb`, `flagm`, `mte`, `mops`, the FP8 family, etc.) are why this crate exists.

## What this crate does

- **On Windows aarch64**: detects all 73 stdarch feature names on **stable Rust** with no `#![feature(...)]` gate — including the names std only accepts on nightly. Probes every `PF_ARM_*` constant in Windows SDK 26100, derives RDM via the same DP/LSE inference .NET 10 uses, and (with `--features registry`) decodes the `HKLM\…\CentralProcessor\0\CP <hex>` `ID_AA64*_EL1` snapshots Windows publishes — same undocumented-but-stable approach LLVM, pytorch/cpuinfo, and Microsoft's own ONNX Runtime use.
- **On non-Windows aarch64**: macros are a pure passthrough to `std::arch::is_aarch64_feature_detected!`. Std handles those targets correctly already; we add nothing. Stable feature names work; the 32 unstable names need the user's own nightly + `#![feature(stdarch_aarch64_feature_detection)]`, same as if you used std directly.
- **On non-aarch64**: every documented name returns `false`. Lets cross-platform code use one spelling.

## Install

```sh
cargo add winarm-cpufeatures                       # IPFP-only path
cargo add winarm-cpufeatures --features registry   # IPFP + registry decoder
```

Documentation: [docs.rs/winarm-cpufeatures](https://docs.rs/winarm-cpufeatures).

## Drop-in for std

Same call shape, same dashed feature spelling (`sve2-aes`, `sme-fa64`, `pauth-lr`, …); the macro just carries a `_fast` suffix. Migration is one import line:

```diff
-use std::arch::is_aarch64_feature_detected;
+use winarm_cpufeatures::is_aarch64_feature_detected_fast;
```

Every existing call site stays unchanged.

```rust
use winarm_cpufeatures::is_aarch64_feature_detected_fast;

if is_aarch64_feature_detected_fast!("rdm") { /* vqrdmlahq_s16 etc. */ }
if is_aarch64_feature_detected_fast!("bf16") { /* bfdot */ }
if is_aarch64_feature_detected_fast!("sve")  { /* SVE kernel */ }
```

Or the struct-style API for batched checks:

```rust
use winarm_cpufeatures::{Features, Feature};

let f = Features::current();
if f.has(Feature::Bf16) && f.has(Feature::I8mm) {
    // Armv8.6 dot-product path
}
```

## Two query paths

| API | What it reads on Windows aarch64 |
|---|---|
| `is_aarch64_feature_detected_fast!` | IPFP-only cache. Names IPFP can't see (`paca`, `bti`, `dpb`, `flagm`, `mte`, `fhm`, `fcma`, `frintts`, `sm4`, …) silently return `false`, matching std's behavior. |
| `Features::current_full()` | IPFP + registry cache (when `--features registry` is on; its runtime gate defaults on — opt out with `set_registry_enabled(false)`). Covers the ~25 names IPFP can't reach. One snapshot, then any number of bit tests via `.has(Feature::*)`. |

On non-Windows aarch64 and non-aarch64, `Features::current_full()` is identical to `Features::current()` (no registry layer).

Neither `is_aarch64_feature_detected_fast!` nor `Features::current()` ever reads the registry — they are IPFP-only. `Features::current_full()` is the only registry-aware read.

## Const name lookup

`Feature::from_name` is a `const fn` that folds a stdarch feature name into a `Feature` discriminant at compile time. Drive a single `current_full()` snapshot lookup with no per-call string dispatch — the shape a consumer like archmage wires in behind its own string-literal API:

```rust
use winarm_cpufeatures::{Feature, Features};

const SHA3: Feature = match Feature::from_name("sha3") {
    Some(f) => f,
    None => unreachable!(),
};
if Features::current_full().has(SHA3) { /* sha3 instructions */ }
```

## Cargo features

- `registry` — links the `HKLM\…\CentralProcessor\0\CP <hex>` registry decoder. Off by default. When enabled, the registry path is consulted automatically; sandboxed processes can opt out with `set_registry_enabled(false)`.
- `nightly-sve` — enables `tests/sve_execution.rs` (verifies SVE detection against actually executing an SVE instruction). Test-only; requires nightly rustc.

## Compile-time cost

Calling our macro is the same cost as calling std's. Measured at 0.16s for 480 invocations on aarch64-pc-windows-msvc — identical to `std::arch::is_aarch64_feature_detected!` within noise. See `contrib/compile-bench/`.

## MSRV

Rust 1.85. Bumping MSRV is a minor-version change.

## Versioning & stability

Semantic versioning. The public API is the `is_aarch64_feature_detected_fast!`
macro, the `Features` / `Feature` types (including `Features::current`,
`Features::current_full`, `Features::has`, and the `Feature::from_name`
const fn), and `set_registry_enabled`. Private items (`is_detected`, the
macro arms, the `cache` module internals) are `#[doc(hidden)]` and may
change in any release.

The registry decoder reads `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\CP <hex>`,
the same undocumented-but-stable AArch64 ID-register snapshot LLVM,
pytorch/cpuinfo, ONNX Runtime, and Microsoft itself rely on. If
Microsoft ever changes the layout, we'll cut a patch release; until
then it's been the canonical Windows-ARM feature source for a decade.

## Comparison to other crates

- [`cpufeatures`](https://crates.io/crates/cpufeatures) (RustCrypto) is
  the widely-used cross-platform feature detector but explicitly punts
  on Windows-ARM and only exposes `aes`/`sha2`/`sha3` on aarch64. Use
  both crates side-by-side: `cpufeatures` for x86 + Linux/macOS aarch64,
  this crate for Windows-on-ARM.
- [`aarch64-cpu`](https://crates.io/crates/aarch64-cpu) is a bare-metal
  register-access crate for kernel/embedded code. Different domain.

## Contributing

Bug reports and PRs welcome — please file at
[github.com/imazen/winarm-cpufeatures](https://github.com/imazen/winarm-cpufeatures).
If you have access to AArch64 hardware not yet covered by
`tests/hardware_assertions.rs` (especially Apple silicon, fresh
Snapdragon X variants, or future SME-capable parts), contributing a
known-feature-set assertion is the highest-leverage way to harden
detection.

## License & Support
**Imazen-Supported:** Tier 1 — Core Production · **API (Semver):** Settled

Sustainably maintained by [Imazen](https://www.imazen.io). Our business, for the last 15 years, has been entirely focused on providing reliable OSS libraries, tools, and imaging servers to developers. Need our dual-licensed `zen*` codecs or imaging servers in closed-source or SaaS projects? One [All Products Pack](https://www.imazen.io/pricing) commercial-permissive license covers all of them (starting at $1 for qualifying startups/OSS).

Dual-licensed under [MIT](https://github.com/imazen/winarm-cpufeatures/blob/main/LICENSE-MIT) or [Apache-2.0](https://github.com/imazen/winarm-cpufeatures/blob/main/LICENSE-APACHE).

## Part of the Imazen Ecosystem

| | |
|:--|:--|
| **Codecs** ¹ | [zenjpeg] · [zenpng] · [zenwebp] · [zengif] · [zenavif] · [zenjxl] · [zenjxl-decoder] · [jxl-encoder] · [zenbitmaps] · [zentiff] · [ultrahdr] |
| Internals & compression | [rav1d-safe] · [zenavif-parse] · [zenavif-serialize] · [zenav1-svt] · [zenflate] · [zenzstd] · [zenhash] |
| Processing & color | [zenresize] · [zenquant] · [zenblend] · [zenfilters] · [zensally] · [zentone] · [zenpixels] · [zenpixels-convert] · [linear-srgb] · [garb] · [zenyuv] · [lcms] |
| Pipeline, metrics & ML | [zenpipe] · [zencodec] · [zencodecs] · [zenlayout] · [zennode] · [zenwasm] · [zensim] · [zensim-regress] · [fast-ssim2] · [butteraugli] · [zenanalyze] · [zenpredict] · [zenpicker] · [zenanalyze-api] · [imazen-26] |
| Rust foundations | [archmage] · [magetypes] · [magemath] · [enough] · [how-far] · [how-far-really] · [whereat] · [zenbench] · **winarm-cpufeatures** · [cargo-copter] · [cargo-read] |
| Products & catalog | [Imageflow] ([.NET][imageflow-dotnet] · [Node][imageflow-node] · [Go][imageflow-go]) · [Imageflow Server] · [ImageResizer] (C#) · [All 80+ crates & support tiers](https://www.imazen.io/open-source) · [All Products Pack](https://www.imazen.io/pricing) |

<sub>¹ 100% safe, pure-Rust codecs</sub>

[Imazen Open Source](https://www.imazen.io/open-source) · [All Products Pack ($1+)](https://www.imazen.io/pricing) · [@imazen](https://github.com/imazen) · [@lilith](https://github.com/lilith) · [lib.rs/~lilith](https://lib.rs/~lilith)

[zenjpeg]: https://github.com/imazen/zenjpeg
[zenpng]: https://github.com/imazen/zenpng
[zenwebp]: https://github.com/imazen/zenwebp
[zengif]: https://github.com/imazen/zengif
[zenavif]: https://github.com/imazen/zenavif
[zenjxl]: https://github.com/imazen/zenjxl
[zenjxl-decoder]: https://github.com/imazen/zenjxl-decoder
[jxl-encoder]: https://github.com/imazen/jxl-encoder
[zenbitmaps]: https://github.com/imazen/zenbitmaps
[zentiff]: https://github.com/imazen/zenextras
[ultrahdr]: https://github.com/imazen/ultrahdr
[rav1d-safe]: https://github.com/imazen/rav1d-safe
[zenavif-parse]: https://github.com/imazen/zenavif
[zenavif-serialize]: https://github.com/imazen/zenavif
[zenav1-svt]: https://github.com/imazen/zenav1-svt
[zenflate]: https://github.com/imazen/zenflate
[zenzstd]: https://github.com/imazen/zenzstd
[zenhash]: https://github.com/imazen/zenhash
[zenresize]: https://github.com/imazen/zenresize
[zenquant]: https://github.com/imazen/zenquant
[zenblend]: https://github.com/imazen/zenblend
[zenfilters]: https://github.com/imazen/zenpipe
[zensally]: https://github.com/imazen/zensally
[zentone]: https://github.com/imazen/zentone
[zenpixels]: https://github.com/imazen/zenpixels
[zenpixels-convert]: https://github.com/imazen/zenpixels
[linear-srgb]: https://github.com/imazen/linear-srgb
[garb]: https://github.com/imazen/garb
[zenyuv]: https://github.com/imazen/zenjpeg
[lcms]: https://github.com/imazen/lcms
[zenpipe]: https://github.com/imazen/zenpipe
[zencodec]: https://github.com/imazen/zencodec
[zencodecs]: https://github.com/imazen/zenpipe
[zenlayout]: https://github.com/imazen/zenpipe
[zennode]: https://github.com/imazen/zennode
[zenwasm]: https://github.com/imazen/zenwasm
[zensim]: https://github.com/imazen/zensim
[zensim-regress]: https://github.com/imazen/zensim
[fast-ssim2]: https://github.com/imazen/fast-ssim2
[butteraugli]: https://github.com/imazen/butteraugli
[zenanalyze]: https://github.com/imazen/zenanalyze
[zenpredict]: https://github.com/imazen/zenanalyze
[zenpicker]: https://github.com/imazen/zenanalyze
[zenanalyze-api]: https://github.com/imazen/zenanalyze
[imazen-26]: https://github.com/imazen/imazen-26
[archmage]: https://github.com/imazen/archmage
[magetypes]: https://github.com/imazen/archmage
[magemath]: https://github.com/imazen/archmage
[enough]: https://github.com/imazen/enough
[how-far]: https://github.com/imazen/how-far
[how-far-really]: https://github.com/imazen/how-far
[whereat]: https://github.com/lilith/whereat
[zenbench]: https://github.com/imazen/zenbench
[cargo-copter]: https://github.com/imazen/cargo-copter
[cargo-read]: https://github.com/imazen/cargo-read
[Imageflow]: https://github.com/imazen/imageflow
[Imageflow Server]: https://github.com/imazen/imageflow-dotnet-server
[ImageResizer]: https://github.com/imazen/resizer
[imageflow-dotnet]: https://github.com/imazen/imageflow-dotnet
[imageflow-node]: https://github.com/imazen/imageflow-node
[imageflow-go]: https://github.com/imazen/imageflow-go
