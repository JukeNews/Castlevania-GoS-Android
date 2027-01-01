# Blood 0.0.30 — four-host builder source metadata evidence

**Scope: detached source component only.** This checks the already-present
desktop and Android builder version fields (both 1.1.10, Android
`versionCode 120`) and pure numeric version rules. The host parser accepts
a proposed advance to 121, rejects a downgrade to 119, and never writes
or applies a requested value. No APK, installed builder/game, game runtime,
DRM, loader, device or installer execution is qualified.

The common fixture source is `4db147ac0f710a59ae9112c033b5b13bfe51523e`.
Its `package.blood` keeps historical `toolchain: "0.0.28"`
(SHA-256 `655da382e0b3aeb3734326cfd1e96e3f7955c8307eb8652960996be2299b13da`).
The native 0.0.30 experiments explicitly use authenticated official local
compilers and matching standard stores; no compiler repin or migration
of the existing builder follows from these checks. This technical ledger
supersedes the earlier three-host evidence note.

## Actual hosted native qualification

| Native host | Exact tested commit | Successful CI | Compiler build / store vintage |
| --- | --- | --- | --- |
| Windows x64 | `d8d744b0365a5be4aed4cf49a9734acd4d4d666a` | [53094351955](https://github.com/JukeNews/Castlevania-GoS-Android/actions/runs/53094351955) | `29ac5249` / `0a10e4f8` |
| macOS ARM64 (not translated) | `6ed09f71174bd5c306d279f93e3d72472b1a6c2a` | [53099769413](https://github.com/JukeNews/Castlevania-GoS-Android/actions/runs/53099769413) | `76630ce8` / `0a10e4f8` |
| Linux ARM64 | `fcaecb9b4e9114e50675f2831b5f620f59c3d475` | [53100087765](https://github.com/JukeNews/Castlevania-GoS-Android/actions/runs/53100087765) | `a0f93d20` / `0a10e4f8` |
| Linux x86_64 | `8946b951640f101d25523d8736167c0b5035270a` | [53103403561](https://github.com/JukeNews/Castlevania-GoS-Android/actions/runs/53103403561) | `b47e811c` / `0a10e4f8` |

On each host five Blood suites passed in VM/dev, native/dev and native/release
(15 suite executions, zero skips, refusals or failures). Actual native smoke
ran, and the registered Python and independent C11 consumers each checked
72 calls (66 signed code decisions and six unsigned version comparisons).
Both trap indicators remained zero and loaded-library identity was checked.
Each wrong signed and unsigned C oracle expectation was deliberately
refused with exit codes 4 and 5; the correct oracle exited 0.
The Linux x86_64 C consumer differs from the Linux ARM64 counterpart only
in its native architecture preprocessor guard, not the fixture logic.

Exact independent typed-oracle SHA-256 (explicitly asserted in the Linux x64
run): `a82624038155ea81dd167c01a9c4c4fd513fde275cb016ceda10c7e225aa9148`

Generated public C-header SHA-256, byte-identical across all four runs:
`880b19eed851129b88d2fd8df615811301ddae9469bd6e5e2d61d08103c58b03`

## Official toolchain and ephemeral product identities

| Host | Official archive SHA-256 | Standard-store SHA-256 | Native test library SHA-256 |
| --- | --- | --- | --- |
| Windows x64 | `cd2afe5aeeb4a63d72cf7800b27bb349a99b069ddbae7592852778dbf9fddbec` | `d38ca5365b9f53000c72fba54d249bae3fe527cb021a64beb2f229758f86518e` | `2eff7f427242c5b7fa75937db53a88520ef3fe4ac3ce8910cd4c4c89cab1b263` |
| macOS ARM64 | `302e8fa1c7cdf15822870f8c4577eb7fd1f4796f06beedba6f545f2ac55007ed` | `200a672d7c351b09bdfee10c856b131f05e7f9937d4a1aa6e0e0f8a2844b9024` | `9dac9fd19646b0add344362bafa12e529b320a4762f3f63fde7b5a33f0d75a61` |
| Linux ARM64 | `db755c912a1de54152ba1cb7bebcc0cf7266356416df4f29e650df3bae96a387` | `07907a13f59d6c757905e263680cfd702aa2190943c924c059077da155757414` | `71274419ec81f489b98338a45d3494a3419f8e1eb45acaa88a86ff05750de10c` |
| Linux x86_64 | `634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab` | `15566757746fd75ac8c4f19610eb5ddc523a4fc22cdfca8f5a33debdecf73364` | `4e183d94a455197671bb5a875669451f4e9656ea9970e47e458bdaef6c21b7ef` |

These are authenticated toolchain and temporary native artifact identities,
not distributable binaries or a product release. The separate Python host
metadata CLI tests do not substitute for these native Blood ABI receipts.

Native host success is not Android/device support, game/loader/DRM or
installed builder behavior, application runtime parity, output integrity,
performance or clean installation. No game assets, protected/donor inputs,
music, APKs, actual installer execution or runtime were involved; no compiled
test outputs were published. Main, tags, releases and the earlier native
proof branches remain unchanged.
