# Release hardening: evidence (phase 2 spec §4.4)

Scope: `xat/Config/Release.xcconfig`, applied as `baseConfigurationReference` of the `xat`
target's Release configuration in `xat.xcodeproj/project.pbxproj`. Debug is unchanged (no
`Debug.xcconfig`: no Debug setting needed changing). Symbol/string/control-flow obfuscation is
out of scope (commercial tools such as iXGuard/DexGuard).

## Settings applied (Release)

| Key | Value | Effect |
|---|---|---|
| STRIP_INSTALLED_PRODUCT / STRIP_STYLE / DEPLOYMENT_POSTPROCESSING | YES / all / YES | Binary stripped to undefined-symbol imports only |
| COPY_PHASE_STRIP | YES | Copied resources/frameworks stripped |
| DEAD_CODE_STRIPPING | YES | Unused code removed |
| DEBUG_INFORMATION_FORMAT | dwarf-with-dsym | DWARF goes to `xat.app.dSYM` beside the product |
| SWIFT_OPTIMIZATION_LEVEL / SWIFT_COMPILATION_MODE | -O / wholemodule | Whole-module optimisation (`swiftc -O -whole-module-optimization`) |
| ENABLE_TESTABILITY / ENABLE_NS_ASSERTIONS | NO / NO | No `-enable-testing`, no NS assertions |
| SWIFT_ACTIVE_COMPILATION_CONDITIONS | (empty) | Clears inherited `DEBUG`; `#if DEBUG` blocks compile out |
| OTHER_SWIFT_FLAGS | `$(inherited) -assert-config Release` | `assert()` off, `precondition()` kept |
| GCC_PREPROCESSOR_DEFINITIONS | `$(inherited)` | No `DEBUG` defined for C/ObjC |

Target-level keys in `project.pbxproj` override the xcconfig. The xat Release target block was
checked and declares none of the keys above, so no pbxproj values needed removing.

Verified defaults (no setting added): stack protector is on (`__stack_chk_guard` and
`__stack_chk_fail` are imported) and the binary is PIE (`MH_PIE` in `otool -hv`).

**E2EECore:** it is a C-only SwiftPM package, so it inherits the project-level Release settings,
not the xat xcconfig. Its C sources compile with `-Os` (Release default, not `-O0`), and the
package has no Swift sources. Its `.o` debug info goes to the same dSYM. Only the app target
was changed.

## Evidence: before / after

Both builds are clean copies of git HEAD (`git archive`). The "after" copy is HEAD plus only
the two hardening files. This isolates the change from parallel worker edits in the shared
working tree (`xat/xat/Security/`, `DagStore`, `StateFile`, and others).

Measured with `/private/tmp/.../scratchpad/measure/measure.sh` on
`xat.app/xat` from `xcodebuild -configuration Release -destination 'generic/platform=iOS'
CODE_SIGNING_ALLOWED=NO build`:

| Metric | HEAD (before) | Hardened (after) |
|---|---|---|
| Binary size | 1,940,112 B | 907,216 B (-53%) |
| `nm -a` lines | 18,692 | 1,157 |
| Defined symbols (`nm -a`, 3-field lines) | 4,906 | 1 |
| Swift-mangled `$s` names | 9,773 | 962 (undefined imports only) |
| Undefined symbols | 1,155 | 1,155 |
| `nm` names matching xctest/XCTest/testHook/debugOnly/E2E | 123 | 0 |
| `__stack_chk_guard` imported | yes | yes |
| PIE flag | present | present |
| DWARF in binary / dSYM in `.app` | no / no | no / no (dSYM is a sibling) |
| `-DDEBUG` or `-enable-testing` in compile logs | none | none |
| Swift driver flags | `-O -whole-module-optimization` | `-O -whole-module-optimization -assert-config Release` |

Raw outputs: `scratchpad/measure/base.txt` and `scratchpad/measure/hard.txt`.

Strings grep (both builds identical, as expected): `E2E_DIR`, `XCTest`, `xatTests`, `DEBUG`,
`SwiftUI Preview`, `PreviewProvider` all 0 matches. `Secure session established` and
`localhost:1800` each appear once in both builds (see limitations).

`#if DEBUG` audit: `grep -rn '#if.*DEBUG'` over `xat/xat` returns nothing at HEAD, so there
are no debug-only test hooks to remove. The e2e hook is in `xatUITests` (test-only, reads
`E2E_DIR`) and is not in the app binary.

## dSYM handling

`DEBUG_INFORMATION_FORMAT = dwarf-with-dsym` keeps `xat.app.dSYM` next to `xat.app` in the
build products. It is never inside the `.app`, so it is not in the `.ipa`. For an archive, keep
the dSYM out of the export (Xcode does this by default) and store it with the release build for
crash symbolication (for example, in `dSYMs/` outside the repo). Do not ship it.

## Testing

| Command | Result |
|---|---|
| Release generic iOS build, clean HEAD+hardening copy (`CODE_SIGNING_ALLOWED=NO`) | BUILD SUCCEEDED |
| Release generic iOS build, clean HEAD (before) | BUILD SUCCEEDED |
| Debug generic iOS build, clean HEAD+hardening copy | BUILD SUCCEEDED |
| `xcodebuild test -scheme xat -configuration Debug -destination 'platform=iOS Simulator,id=D0044040-…' -only-testing:xatTests` (iPhone 17 Pro, iOS 26.3) | TEST SUCCEEDED, 48 tests, 0 failures |
| Release simulator build (iPhone 17 Pro, iOS 26.3), install and `simctl launch` | Launched; screenshot shows chat list |
| `plutil -lint xat.xcodeproj/project.pbxproj` | OK |

The Release smoke test reached the chat list, but it did not run the two-simulator e2e script
(`xat/scripts/e2e_p2p.sh`). That still needs running separately.

## Limitations (honest)

- Stripping and PIE/stack protection raise the cost of reverse engineering. They do not stop a
  determined analyst. Obfuscation is out of scope.
- The Swift runtime and framework symbol imports stay in the binary (undefined symbols are
  unchanged at 1,155). Swift metadata strings remain.
- `localhost:18000` (`PeerManager.defaultSeed`) and `Secure session established` remain in
  Release. They are product/dev defaults, not `#if DEBUG` hooks. A dev seed URL in a release
  build should be reviewed separately (it is not part of §4.4).
- `project.pbxproj` was re-serialised by Xcode during the builds (object order changed). The
  semantic diff against HEAD is only the Config group, the file reference, and
  `baseConfigurationReference` on the xat Release configuration.
- `Debug.xcconfig` was not created: nothing in Debug needed changing.
