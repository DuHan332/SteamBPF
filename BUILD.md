# Building SteamBPF

The main build packages the restored SteamBPF console interface with the unchanged original `SteamFamily.dll`. It does not compile the previous custom native module or bundle the original EXE.

## Requirements

- Windows x64 and 64-bit Python 3.9 or later.
- PyInstaller dependencies in `packaging/build-tools/`, restored with `python -m pip install --target packaging/build-tools -r packaging/requirements-build.txt` if needed.
- Exact original executable stored as `upstream/SteamFamily-2.0.1.exe.bin` (excluded from Git).

Original SHA-256:

`fd7099a03e2a72a4f1d3c0d6047b2ae56784ad08d7fff50e916d5d1e04785fd4`

## Build

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

The build extracts resource 106 into `payload/SteamFamily.dll`, verifies its SHA-256, runs offline controller / UI tests, then packages `dist/SteamBPF.exe`. To select another path to the same exact original file, use `-SourceExe 'C:\path\to\original.exe'`.

Required DLL SHA-256:

`281ef24f919a27d01f5590aba79f04f8285891f29b01ccca613084b49a7db68f`

## Runtime

`steambpf_gui.py` supplies the old interface. `steambpf_module.py` finds the Steam client, verifies and caches the original DLL, loads it with the system loader if necessary, and uses the original `SteamFamilyUnlockerV2` pipe commands: `SET_PROTECTION`, `SET_SILENT`, and `SET_CUSTOM_NAME`. The pipe server PID must match the selected Steam process. A compatible existing endpoint is reused before considering injection. No Steam instruction signatures or shared-game messages are independently rewritten by the Python controller.

`steambpf_win32.py` provides Windows loader/process primitives only. `steambpf_startup.py` supplies the UI's graceful cold-start action: request exit, wait up to 20 seconds, launch as the desktop user, and wait up to 90 seconds for the client module. It does not force-terminate Steam or games. Selected core flags are persisted to the original `HKCU/Software/SteamFamilyUnlocker/V2` values. The original DLL is cached under `%LOCALAPPDATA%/SteamBPF/original-modules/<sha256>/` so a loaded DLL outlives the packaging extraction directory.

The sharing behavior, message interception, and custom-name implementation come from the unchanged original DLL. The UI is the requested old console interface, not the original EXE's window/tray/scaling implementation. Account filtering remains removed. Successful configuration does not prove that every internal hook is active or that sharing works on a given Steam version; the original pipe does not report those details.

The source EXE's cloud sync routine is not part of this application. No key/token extraction, cloud list download, comparison, or upload is implemented by the UI/controller. The original DLL has no directly imported HTTP or socket client; Steam itself still uses its own networking. This is a bounded static finding rather than a guarantee about all possible runtime behavior of the original DLL.

## Validation and previous versions

Offline tests verify exact DLL identity, original command formatting, repeated-run reuse, settings acknowledgement, cold-start dispatch, and both UI languages. They do not execute the original DLL, access live Steam, or contact servers. Packaging checks additionally verify that neither the original EXE nor `SteamBPFHook.dll` is bundled.

`build_offline.py` also retains the earlier direct-binary variant builder for audit purposes. Running it without `--payload-only` produces the original EXE with four cloud function entries disabled. That variant is not the console UI and is not the default build output. Its static tests verify only twelve changed bytes and unchanged resources.

The previous independent implementation remains backed up under the ignored `build/independent-prototype-backup/` directory. It is not a runtime or packaging dependency. Compiler caches and the analysis folder are also unnecessary; rebuilding requires only the exact original input, current controller/UI sources, icon, and packaging dependencies.
