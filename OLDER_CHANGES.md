# Older changes

Changes of released versions before the current one, newest first.

## [0.5.0] - 2026-12-08

### Added

- Two apps on the same phone connect over loopback after one hands the other its QR text as a link. ([axt-1065](https://github.com/paxel/axt/issues/83))

### Changed

- The specification is version 0.5.0; the vectors, the limits and the relay interface name it. ([axt-1065](https://github.com/paxel/axt/issues/83))
- The conformance operation `parse_qr` answers `same_phone` as well; an adapter of 0.4.0 fails the category `qr` until it does. ([axt-1065](https://github.com/paxel/axt/issues/83))

## [0.4.0] - 2026-12-07

### Added

- The example type Place: a home, a practice or a shop with an address, phones, emails, a website and a position. ([axt-1062](https://github.com/paxel/axt/issues/79))
- The relation kind `axt.parent` links a record to a parent of any sense, with an optional free-text `role` such as `mother`. ([axt-1063](https://github.com/paxel/axt/issues/80))
- The relation kind `axt.located_at` records each stay of a record at a place, from the day it arrived to the day it left. ([axt-1064](https://github.com/paxel/axt/issues/81))

### Changed

- The specification is version 0.4.0, numbered like its release again; the vectors, the limits and the relay interface name it. ([axt-1062](https://github.com/paxel/axt/issues/79))

## [0.3.2] - 2026-12-06

### Changed

- The site shows every table as indented bullets, each row led by its first cell, so pages read well in narrow windows. ([axt-1061](https://github.com/paxel/axt/issues/77))

### Fixed

- The What's new page names 0.3.1 as released instead of not released yet. ([axt-1060](https://github.com/paxel/axt/issues/75))

## [0.3.1] - 2026-12-06

### Fixed

- `types/axt/limits.json` names specification 0.2.0 again, the version its limits belong to, instead of the release number. ([axt-1060](https://github.com/paxel/axt/issues/75))
- The README and the site list the Rust library beside the Dart one, both conforming to AXT 0.2.0, and outdated documentation statements are fixed. ([axt-1060](https://github.com/paxel/axt/issues/75))

## [0.3.0] - 2026-12-06

### Added

- The example type pages and the Bricks page draw each type's fields as bricks, with composites as plates and lists as stacks. ([axt-1054](https://github.com/paxel/axt/issues/63))

### Internal
- ruff 0.17.3 → 0.17.6, coverage 7.17.3 → 7.17.5, packaging 26.3 → 26.4 ([axt-1055](https://github.com/paxel/axt/issues/64)).
- eslint 10.13.0 → 10.16.0, prettier → 3.10.1, typescript-eslint 8.73.0 → 8.74.0, eslint-config-prettier → 10.1.9, @types/node → 26.6.11 ([axt-1055](https://github.com/paxel/axt/issues/64)).
- TypeScript stays 6.0.3: typescript-eslint accepts nothing newer ([axt-1055](https://github.com/paxel/axt/issues/64)).
- Workflow actions: paxel/gates v1.3.0 → v1.4.1, ossf/scorecard-action v2.5.0 → v2.6.0, github/codeql-action v4.39.3 → v4.39.5 ([axt-1055](https://github.com/paxel/axt/issues/64)).
- tzdata 2026.2 → 2026.6 ([axt-1055](https://github.com/paxel/axt/issues/64)).
- cross-spawn 7.1.0 → 7.1.2 and minimatch 11.0.9 → 11.0.10, for GHSA-w3gc-668g-rf8f and GHSA-3924-r96c-gp9w ([axt-1055](https://github.com/paxel/axt/issues/64)).

## [0.2.0] - 2026-11-22

### Added

- A documentation site on GitHub Pages with five tracks: Start, Design an app, Implement a library, Run a relay and Specification. ([axt-1029](https://github.com/paxel/axt/issues/37))
- The specification on the site, every section reference linked to its section. ([axt-1030](https://github.com/paxel/axt/issues/38))
- Reference pages for every schema and example type with fingerprints, the glossary, and the error codes and outcomes. ([axt-1031](https://github.com/paxel/axt/issues/39))
- The Start track: what AXT is, how an exchange goes, its concepts, the libraries and what is new. ([axt-1032](https://github.com/paxel/axt/issues/40))
- The Design an app track: types and their versions, field metadata, the manifest, records, devices, shares and proposals. ([axt-1033](https://github.com/paxel/axt/issues/41))
- The Implement a library track: what a library implements and in what order, the adapter, the suite and the library's repository. ([axt-1034](https://github.com/paxel/axt/issues/42))
- The Run a relay track: running the reference relay behind a proxy, its logs and limits, and a relay of one's own. ([axt-1035](https://github.com/paxel/axt/issues/43))
- Relations on every example type, with the published type `axt.Relation`, and their cases in the `types` vectors. ([axt-1037](https://github.com/paxel/axt/issues/45))
- Typed fields as Avro bricks, `axt.Field` with one brick per value kind and per format, each with its checks. ([axt-1043](https://github.com/paxel/axt/issues/51))
- Offers and files carry each type as a description of bricks, from which its schema is derived; the new vector category `bricks` tests it. ([axt-1044](https://github.com/paxel/axt/issues/52))
- The relation brick `axt.RelationField`: a field of relations, each an `axt.Relation`, in any type, with its rules and limits and `bricks` vectors. ([axt-1046](https://github.com/paxel/axt/issues/54))
- Each example type is published as its description of bricks, one version each, with its derived schema and fingerprint generated beside it. ([axt-1045](https://github.com/paxel/axt/issues/53))
- Relations to records of other senders, named by any key of the sender's set and shown as linked from, with the `records` operation `relations`. ([axt-1038](https://github.com/paxel/axt/issues/46))
- Relations merge per relation between an owner's devices and at a receiver, so additions on two devices both stay and removals stay removed. ([axt-1039](https://github.com/paxel/axt/issues/47))
- Extensions on every example type: an app adds fields of its own as `axt.Extension` records, which others carry unchanged or merge field by field. ([axt-1052](https://github.com/paxel/axt/issues/60))
- Each share says whether a record's relations to unshared targets, outside things and extensions go along; by default they stay out. ([axt-1040](https://github.com/paxel/axt/issues/48))
- A proposal can add, change or remove single relations and set single fields within an extension, element by element. ([axt-1041](https://github.com/paxel/axt/issues/49))
- The Design an app track explains relations and extensions on the page Link records, and the library's build order names them. ([axt-1042](https://github.com/paxel/axt/issues/50))
- The site describes types by their bricks, with reference pages for the bricks, the limits and the descriptions of the example types. ([axt-1051](https://github.com/paxel/axt/issues/59))
- The limits of the specification are published as data in `types/axt/limits.json`, which the documents name instead of stating the numbers. ([axt-1047](https://github.com/paxel/axt/issues/55))
- The adapter protocol is published as the JSON Schema `vectors/adapter.schema.json`, and the runner checks every request and answer against it. ([axt-1049](https://github.com/paxel/axt/issues/57))
- The relay interface is published as the OpenAPI 3.1 document `spec/relay-api.json`, and the relay tests check the reference relay against it. ([axt-1048](https://github.com/paxel/axt/issues/56))

### Changed

- Deleting a relay mailbox that does not exist succeeds with `204`, so a deletion can be repeated. ([axt-1048](https://github.com/paxel/axt/issues/56))
- The documents name the definitions instead of restating them, and the schema attributes are retired: bricks hold texts and checks, which `bricks` vectors test. ([axt-1050](https://github.com/paxel/axt/issues/58))
- The test vectors are those of specification 0.2.0. ([axt-1036](https://github.com/paxel/axt/issues/44))

### Fixed

- At start the reference relay deletes only its own temporary files, so a wrong `--storage` no longer deletes other files. ([axt-1053](https://github.com/paxel/axt/issues/62))

## [0.1.0] - 2026-11-20

### Added

- The repository skeleton with its licences, contribution rules and spec index. ([axt-1000](https://github.com/paxel/axt/issues/1))
- The envelope: every message is a signed `axt.Envelope`, sent live in single-object encoding and in files as an Avro container. ([axt-1001](https://github.com/paxel/axt/issues/2))
- Eight example types under `axt.example.v1`, with the rules for naming, versioning and replacing types. ([axt-1002](https://github.com/paxel/axt/issues/3))
- The time types `axt.Date`, `axt.Time`, `axt.DateTime` and `axt.Duration`, with time zones, partial dates and duration arithmetic. ([axt-1016](https://github.com/paxel/axt/issues/17))
- Field metadata: translated labels, help, emoji, formats, I-Regexp patterns and limits, with the error `VALUE_INVALID` naming the field. ([axt-1017](https://github.com/paxel/axt/issues/18))
- The example types hold their times in the time types and carry labels, help, emoji and checks in English and German. ([axt-1018](https://github.com/paxel/axt/issues/19))
- Records with a stable id and a rising version, sent whole, with updates, deletions and the receiver's own changes. ([axt-1003](https://github.com/paxel/axt/issues/4))
- The manifest, in which an app names the types it takes and what it does with them. ([axt-1004](https://github.com/paxel/axt/issues/5))
- Ed25519 signatures, relay encryption with HPKE and trust on first use. ([axt-1006](https://github.com/paxel/axt/issues/7))
- The protocol of offer, accept, decline, data, acknowledgement and errors. ([axt-1005](https://github.com/paxel/axt/issues/6))
- Three transports: a file, the local network found by QR code, and a relay. ([axt-1007](https://github.com/paxel/axt/issues/8))
- Test vectors for every category, the time types and invalid values among them, and a conformance runner with a reference adapter. ([axt-1009](https://github.com/paxel/axt/issues/10), [axt-1019](https://github.com/paxel/axt/issues/20))
- The reference relay, a sealed mailbox anyone can run. ([axt-1008](https://github.com/paxel/axt/issues/9))
- Device sets: an owner's devices, each with its own key, count as one sender, joined by QR code and removable by any other. ([axt-1022](https://github.com/paxel/axt/issues/24))
- Stamps: every device of an owner changes every record, the later change wins per field, and a record's version is its state stamp. ([axt-1023](https://github.com/paxel/axt/issues/25))
- Sibling sync: an owner's devices send each other only the changed fields of a record, track acknowledgements, and can ask for everything again. ([axt-1024](https://github.com/paxel/axt/issues/26))
- Received records between an owner's devices: another app reaches one device, which passes its messages on, and the owner's changes sync too. ([axt-1025](https://github.com/paxel/axt/issues/27))
- Shares: another user gets only the records the owner shared with them, and the owner can withdraw a record again. ([axt-1026](https://github.com/paxel/axt/issues/28))
- Proposals: another user suggests changes to a shared record, which the owner's user takes or refuses; a taken change goes out as an ordinary update. ([axt-1027](https://github.com/paxel/axt/issues/29))
