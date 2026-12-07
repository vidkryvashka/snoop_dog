# Project AI & Context Efficiency Rules

Follow these rules whenever exploring or modifying this repository to avoid wasting context and latency on unnecessary or oversized files.

## 1. Never Traverse or Read Build / Generated / Cache Directories
Always exclude these paths from `find`, `grep`, `rg`, or file views:
- `Vasyl/build/` (ESP-IDF build artifacts, `.map`, `project_description.json`, object files)
- `Vasyl/.cache/`, `.cache/`, `.git/`
- `producer_Valentine/target/`, `producer_Valentine/mac/target/`, `producer_Valentine/android/**/build/`
- `Cargo.lock` (unless specifically debugging dependency resolution)
- `Vasyl/sdkconfig` (~72 KB generated Kconfig file — use targeted `grep -n "CONFIG_..." Vasyl/sdkconfig` instead of viewing the whole file)

## 2. Check Size Before Reading Any File
Before opening an unfamiliar file, inspect directory contents and line counts first:
```sh
ls -la <dir>
wc -l <files>
```
- **< 250 lines**: safe to read in full if directly relevant to the task.
- **250+ lines**: do **not** read the whole file blindly. First locate symbols/sections with `grep -n` or `rg -n`, then view only the needed line range (`start_line`..`end_line`).

## 3. Target Only the Active Subproject
This monorepo has independent subprojects:
- `Vasyl/` — ESP32-C3 Wi-Fi scanner firmware (ESP-IDF C). Source files live only in `Vasyl/main/` and `Vasyl/include/`.
- `producer_Valentine/mac/` — macOS Rust CLI USB master app (`src/`).
- `producer_Valentine/android/` — Android app (ignore unless explicitly requested).
- `skills/` — agent workflow skills (read a `SKILL.md` only when that skill applies).

Do not read `Vasyl/` files when working purely on `producer_Valentine/mac/` (except to check serial wire format if needed), and do not touch `android/` unless asked.

## 4. Bound Command Outputs
- Avoid recursive `find .` without `-maxdepth` and `-not -path` exclusions.
  - Preferred: `find <subdir> -maxdepth 3 -not -path '*/target*' -not -path '*/build*' -not -path '*/.*'`
- Pipe potentially long command outputs through `head -n 50` or use `git log -n 5`.
