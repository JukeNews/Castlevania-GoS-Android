# Native Linux x86_64 builder **source metadata** proof

This isolated host check uses exact unchanged metadata fixture source
`4db147ac0f710a59ae9112c033b5b13bfe51523e` and the prior green Linux ARM64
proof parent `fcaecb9b4e9114e50675f2831b5f620f59c3d475`.
Only the version-field source text, pure numeric metadata tests, and isolated
host verification files are used. The C11 synthetic consumer differs from
the prior Linux ARM64 one only in its native architecture preprocessor guard.
The actual numeric oracle (66 signed decisions and six unsigned comparisons)
and the two consumer-only negative controls are unchanged. The existing
host metadata CLI reads only source version fields; it neither executes
an installer nor changes these fields.

The official Blood 0.0.30 Linux x86_64 archive census/profile are exact
copies from the verified Dashboard source-only proof
`JukeNews/Dashboard@4540e76f13e27d4af7e1774124c5b8378ee62a2e`.
The identical original project license notices remain intact.

This is a detached metadata component check, not developer-tool installation,
installed builder, game runtime, loader, DRM, APK, device, platform or release
qualification. No game files or music are read and no product is distributed.
