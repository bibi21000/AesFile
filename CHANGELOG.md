# Change Log

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).

## [Unreleased]

### Added

### Changed

### Removed


## [1.0.0] - 2026/12/06

### Added

- Add support for python 3.13 and 3.14

### Changed

- Use new file format (Can break your old crypted files. Look at UPGRADING.md and test it)
- AesCryptor.derive now derives a 32-byte key by default. (Can break your old crypted files. Look at UPGRADING.md and test it)
- derive now uses N=2**17 by default (Can break your old crypted files. Look at UPGRADING.md and test it)


## [0.0.5] - 2025-03-02

### Changed

- Update derivation function


## [0.0.4] - 2025-02-24

### Added

 - Test gihub publishing


## [0.0.3] - 2025-02-23

### Added

 - Add key derivation function (experimental)


## [0.0.2] - 2025-02-20

### Changes

- Rename fernet_file to aes_file
- Update doc


## [0.0.1] - 2025-02-20

### Added

- Initial import
- Split from CofferFile
