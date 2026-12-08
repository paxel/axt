# Changelog

All notable changes to AXT are documented in this file.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning: [SemVer](https://semver.org/).

## [0.5.0]

### Added

- Two apps on the same phone connect over loopback after one hands the other its QR text as a link. ([axt-1065](https://github.com/paxel/axt/issues/83))

### Changed

- The specification is version 0.5.0; the vectors, the limits and the relay interface name it. ([axt-1065](https://github.com/paxel/axt/issues/83))
- The conformance operation `parse_qr` answers `same_phone` as well; an adapter of 0.4.0 fails the category `qr` until it does. ([axt-1065](https://github.com/paxel/axt/issues/83))

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
