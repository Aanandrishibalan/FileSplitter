<img src="assets/icon.png" width="96" alt="File Splitter icon">

# File Splitter & Joiner

A small Windows app that splits any file into encrypted parts and joins them back.

## Features

- Split by number of parts or by part size
- AES-256 encryption with an integrity check on every part
- Batch split files or folders, and batch join them
- Zip and split into one set, or create and extract normal `.zip` files
- Drag and drop

## Install

Download `FileSplitter-Setup.exe` from the Releases page and run it. It installs for the current user only.
It needs Windows 10 or 11.

The installer is not code-signed, so Windows may warn you. Choose **More info**, then **Run anyway**.

## Passwords

Parts made **without** a password can be joined by anyone who has this app. Use a password for private files.
A lost password cannot be recovered.

## Build

```
build.bat
makensis installer\FileSplitter.nsi
```

The second command needs [NSIS](https://nsis.sourceforge.io/).

## Release

Push a tag such as `v1.1.0`. GitHub Actions builds, tests and publishes the release.
The version number is set in `src/FileSplitter.cs` and `installer/FileSplitter.nsi`.
