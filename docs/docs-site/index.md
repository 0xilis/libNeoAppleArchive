# Welcome to NeoAppleArchive!

NeoAppleArchive / libNeoAppleArchive is a project hand-written by Snoolie K for parsing the Apple Archive format on many Unix systems.

The project aims to make working with Apple's Archive format more accessible outside of Apple's own ecosystem, with support for platforms such as macOS, Linux, FreeBSD, iOS, etc.

The Apple Archive format was not publicly reversed or documented anywhere prior, so I had to reverse engineer it on my own. As for Apple Encrypted Archive, work already started for reverse engineering with Snoolie K's libshortcutsign, however later on [kinnay's AEA format docs](https://github.com/kinnay/AEA/blob/main/FORMAT.md) was published and was indeed used as a reference for some AEA code here. Special thanks to plx for doing a lot of the work on AEA decryption for implementing in this library.

libNeoAppleArchive is the oldest open-source library for Apple Archive, and still the best!

# Getting Started

New to libNeoAppleArchive? Start here!

* [Installation](getting-started/installation.md) - Obtaining and building the library.
* [Extracting Archives](getting-started/extracting-archives.md) - Extract an Apple Archive to a directory.
* [Creating Archives](getting-started/creating-archives.md) - Create and compress an Apple Archive from a directory.

# API

Find all functions for libNeoAppleArchive here:

* [NeoAppleArchive types.](api/types)
* [NeoAppleArchive functions.](api/func)

# Articles

Recent posts I have made are:

* [End of assert() / NEO_AA_NullParamAssert() in LNAA - 2026 November 5th](code-quality/EndOfAssert.md) 
