# Getting Started

Welcome to the libNeoAppleArchive Getting Started guide!

This section will walk you through obtaining, building, and using libNeoAppleArchive. By the end, you should have a working understanding of how to extract existing Apple Archives and create new ones.

## Before You Begin

libNeoAppleArchive is a C library. Some familiarity with C programming and compiling C projects is recommended.

Currently, prebuilt dynamic libraries are not provided. To use the library, you will need to build libNeoAppleArchive from its source repository.

## Guides

Follow these guides to get started:

1. [Installation](installation.md) – Obtain the source code and build libNeoAppleArchive.
2. [Extracting Archives](extracting-archives.md) – Extract an Apple Archive into a directory.
3. [Creating Archives](creating-archives.md) – Create an Apple Archive from an existing directory.

## Understanding the Library

There are a few important concepts to understand when working with libNeoAppleArchive:

- **NeoAAArchivePlain:** Represents an uncompressed Apple Archive. This is the primary type to use when working directly with archive contents.
- **NeoAAArchiveGeneric:** Represents an Apple Archive that may use a supported compression format. It provides access to the uncompressed archive through its `raw` field.
- **Compression:** Apple Archives can use different compression formats. libNeoAppleArchive provides functionality for working with several of these formats.

For more information about individual types and functions, see the [API Reference](../api/index.md).

## Need Help?

If you encounter problems, have questions, or want to suggest improvements, visit the [GitHub repository](https://github.com/0xilis/libNeoAppleArchive) or [open an issue](https://github.com/0xilis/libNeoAppleArchive/issues).
