# Changelog

## 0.2.0

- Added user-level Windows self-installation, executable upgrades, and self-uninstallation.
- Added automatic PATH registration for supported Windows portable packages and an opt-out with `install --no-path`.
- Journaled Registry PATH changes with the associated files so interrupted operations can be recovered and completed operations rolled back.
- Added global output modes, file transfer speed and ETA, final statistics, and per-file SHA-256 audit output.
- Added native Windows validation for real Registry updates, running-executable removal, upgrades, duplicate prevention, and interrupted PATH recovery.

## 0.1.1

- Accepted safe relative Rustup executable symlinks during offline discovery while retaining strict file migration checks.

## 0.1.0

- Added offline Windows application discovery, profile migration, verified bundles, portable deployments, and SQLite transactions.
