# CP/M Emulator Agent Instructions

- Follow C11 conventions with 4-space indentation in C source files.
- When updating `z80.c`, keep opcode handlers factored into helpers and match documented Z80 flag behaviour; extend decoder coverage in grouped helpers rather than expanding the top-level `switch` inline.
- Prefer standard library calls and gate any platform-specific code behind `#ifdef` guards.
- Update `README.md` whenever CLI options, instruction coverage, or other user-facing workflows change, and keep the "Roadmap" section in sync with the current opcode roadmap.
- Keep the README's CPMI header description in sync with any future tweaks to the disk-image inference rules so tooling stays aligned.
- Call out any newly supported Z80 prefixes or opcode families in both commit messages and documentation so follow-up tasks can focus on validation.
- Shell scripts must use `#!/usr/bin/env bash` and start with `set -euo pipefail`.
- Run `make` before committing changes that affect the emulator core.
- The CP/M regression mounts a generated disk image via `examples/bios_disk.bin`; keep the BIOS trap semantics compatible with that program when changing disk geometry or trap handlers.
- When expanding CP/M device coverage, prefer separate host streams (stdout/stderr/files) so the Python tests can capture console versus list/punch output independently.

## Roadmap Context (v0.3 → v1.0)

Current milestone: **v0.3 complete** — Full ED block I/O, IX/IY variants, CP/M 2.2 supervisor boots cleanly.

Next milestones (see README "Roadmap" section):
- **v0.4** — Interrupt & timing validation (IM 0/1/2, EI/DI, zexall traces)
- **v0.5** — Disk controller fidelity (FDC semantics, CRC, motor, seek timing)
- **v0.6** — Memory banking for CP/M 3 (16 KiB bank switching)
- **v0.7** — Extended device emulation (auxiliary devices, independent streams)
- **v0.8** — System regression hardening (warm-boot coherence, multi-drive stress)
- **v0.9** — Observability (`--trace` flag, structured logging)
- **v1.0** — CI/CD pipeline (GitHub Actions)

When implementing roadmap items, update the checklist in README.md and adjust this file if new conventions emerge.
