# Blood 0.0.30 — builder metadata evidence

**Status: experimental source component, verified on three native host platforms.** No APK, game content, device, installer, or runtime qualification.

This checks the existing desktop and Android *builder source* version fields (both `1.1.10`, Android `versionCode 120`) and a pure numeric rule: keep the base code, permit a valid increase up to 2,147,483,647, and reject a downgrade or a value outside that range. The host parser also checks whether the two numeric version triples match. It never changes the files or applies a requested code. An installed builder or game may be different.

## Actual CI evidence

All three runs completed successfully on 2027-01-01. Each used the exact official, checksum-verified Blood 0.0.30 compiler and matching standard store, an isolated work directory, and a sparse checkout of source metadata and test files.

| Native host | Verified source commit | CI run | Actual compiler build |
| --- | --- | --- | --- |
| Windows x64 | `d8d744b0365a5be4aed4cf49a9734acd4d4d666a` | [53094351955](https://github.com/JukeNews/Castlevania-GoS-Android/actions/runs/53094351955) | `#29ac5249` |
| macOS ARM64 | `6ed09f71174bd5c306d279f93e3d72472b1a6c2a` | [53099769413](https://github.com/JukeNews/Castlevania-GoS-Android/actions/runs/53099769413) | `#76630ce8` |
| Linux ARM64 | `fcaecb9b4e9114e50675f2831b5f620f59c3d475` | [53100087765](https://github.com/JukeNews/Castlevania-GoS-Android/actions/runs/53100087765) | `#a0f93d20` |

For **each host**, five Blood test suites passed in VM, native development, and native release modes (15 suite executions; the same 72 typed fixture assertions per mode). A native smoke executable ran; a Python consumer and an independent C11 consumer each checked 72 calls (66 signed code decisions and six unsigned version comparisons). Thread registration succeeded, the loaded library identity was verified, and both trap indicators remained zero. Deliberately wrong signed and unsigned C oracle expectations failed with exit codes 4 and 5 respectively; the correct oracle exited 0.

The host-source CLI independently confirmed the default code 120, accepted proposed code 121 without modifying source, and rejected proposed code 119. These are synthetic numeric/metadata checks, not an APK build.

## Reproducible identities

The three jobs used store vintage `#0a10e4f8`. The archives were verified before extraction. The checks include full archive and standard-store census; the Windows compiler signatures and macOS code signatures were also checked.

| Host | Official archive SHA-256 | Standard-store census SHA-256 |
| --- | --- | --- |
| Windows x64 | `cd2afe5aeeb4a63d72cf7800b27bb349a99b069ddbae7592852778dbf9fddbec` | `d38ca5365b9f53000c72fba54d249bae3fe527cb021a64beb2f229758f86518e` |
| macOS ARM64 | `302e8fa1c7cdf15822870f8c4577eb7fd1f4796f06beedba6f545f2ac55007ed` | `200a672d7c351b09bdfee10c856b131f05e7f9937d4a1aa6e0e0f8a2844b9024` |
| Linux ARM64 | `db755c912a1de54152ba1cb7bebcc0cf7266356416df4f29e650df3bae96a387` | `07907a13f59d6c757905e263680cfd702aa2190943c924c059077da155757414` |

All three jobs produced the same generated C header SHA-256: `880b19eed851129b88d2fd8df615811301ddae9469bd6e5e2d61d08103c58b03`.

| Host | Built test library SHA-256 | Built smoke executable SHA-256 |
| --- | --- | --- |
| Windows x64 | `2eff7f427242c5b7fa75937db53a88520ef3fe4ac3ce8910cd4c4c89cab1b263` | `b356f5cffa818724a56ad01799e9659410e8b1577ca8fcad7c52f7779649e454` |
| macOS ARM64 | `9dac9fd19646b0add344362bafa12e529b320a4762f3f63fde7b5a33f0d75a61` | `70e82ac18a08ff26801eeeca18ad58c41cb94379caa26a9ea9db48ae06c8e3d8` |
| Linux ARM64 | `71274419ec81f489b98338a45d3494a3419f8e1eb45acaa88a86ff05750de10c` | `a2c2d0792316441ef9aa919c3c83960b91e96d8a3989979a8ff16f158cef2099` |

These hashes identify ephemeral CI outputs; this ledger does not publish or distribute a binary.

## Source provenance and limits

The common metadata fixture source is [`4db147ac0f710a59ae9112c033b5b13bfe51523e`](https://github.com/JukeNews/Castlevania-GoS-Android/tree/4db147ac0f710a59ae9112c033b5b13bfe51523e/blood). Its `package.blood` retains historical `toolchain: "0.0.28"` (SHA-256 `655da382e0b3aeb3734326cfd1e96e3f7955c8307eb8652960996be2299b13da`). The successful jobs explicitly executed verified **0.0.30** binaries. This is compatibility evidence, not a changed manifest, compiler repin, or application migration. The earlier 0.0.24 and 0.0.28 evidence remains intact, including the separate [0.0.28 Windows ARM64 proof](https://github.com/JukeNews/Castlevania-GoS-Android/actions/runs/52837648525); this is not a 0.0.30 Windows ARM64 result.

Continue to treat the component as detached from the normal builder. To claim real builder parity would require separately integrating and verifying its public, non-game metadata interface and testing the affected application entry point. Matching source version fields alone proves neither an installed version nor an output's integrity or behavior. ARM64 host success does not imply Android/device success.

Main, tags, and published releases were not changed. No APK, donor file, proprietary asset, music, game runtime, installation, or device test was involved.
