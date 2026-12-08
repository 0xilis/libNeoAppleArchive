buildDir = build
OS := $(shell if [ -n "$$OS" ]; then echo "$$OS"; else uname; fi)
CFLAGS += -fPIC -Wall -pedantic -Wextra -Ibuild/lzfse/include -Ibuild/libzbitmap/include -I/opt/homebrew/opt/openssl@3/include
ifeq ($(OS),Darwin) 
  CC ?= clang
else
  CC ?= gcc
endif

# Paths for LZMA
LZMA_CFLAGS ?= $(shell pkg-config --cflags liblzma 2>/dev/null)

CFLAGS += $(LZMA_CFLAGS)

DEBUG ?= 0

ifeq ($(DEBUG), 1)
ifeq ($(OS),Windows_NT) 
  # AddressSanitizer not available on Windows under ucrt64
else
  CFLAGS += -g -fsanitize=address
endif
else
  CFLAGS += -Os
endif

# Paths for lzfse
LZFSE_DIR = libNeoAppleArchive/compression/lzfse
# The installation prefix (where the lzfse library will be built to)
BUILD_DIR = ../../../build/lzfse
# Paths for libzbitmap
LIBZBITMAP_DIR = libNeoAppleArchive/compression/libzbitmap
libzbitmapBuildDir = build/libzbitmap/lib/

EXCLUDE_AEA_SUPPORT ?= 0

ifeq ($(EXCLUDE_AEA_SUPPORT), 1)
  CFLAGS += -DEXCLUDE_AEA_SUPPORT=1
endif

output: $(buildDir) $(libzbitmapBuildDir)
	@# Ensure we have dependencies installed...
	@set -e; \
	for dep in openssl zlib liblzma; do \
		if ! pkg-config --exists "$$dep"; then \
			echo "Missing dependency: $$dep (pkg-config could not find it)."; \
			echo "Install the development package for $$dep, then try again."; \
			exit 1; \
		fi; \
	done
	@# Ensure we have our submodules...
	@set -e; \
	for dir in libNeoAppleArchive/compression/lzfse libNeoAppleArchive/compression/libzbitmap; do \
		if [ ! -f "$$dir/Makefile" ]; then \
			echo "lzfse/libzbitmap is missing! (did you fetch the git submodule?)"; \
			exit 1; \
		fi; \
	done
	@ # Build liblzfse submodule
	@echo "building liblzfse..."
	$(MAKE) -C $(LZFSE_DIR) install INSTALL_PREFIX=$(BUILD_DIR)
	@ # Build libzbitmap submodule
	@echo "building libzbitmap..."
	$(MAKE) -C $(LIBZBITMAP_DIR)
	mv $(LIBZBITMAP_DIR)/libzbitmap.a build/libzbitmap/lib/
	cp $(LIBZBITMAP_DIR)/libzbitmap.h build/libzbitmap/include/
	@echo "building lzraven..."
	@$(CC) -c libNeoAppleArchive/compression/lzraven/lzraven.c -o build/obj/lzraven.o $(CFLAGS)
	@ # Build libNeoAppleArchive.a
	@echo "building libNeoAppleArchive..."
	@$(CC) -c libNeoAppleArchive/neo_aa_header.c -o build/obj/neo_aa_header.o $(CFLAGS)
	@$(CC) -c libNeoAppleArchive/libNeoAppleArchive_internal.c -o build/obj/libNeoAppleArchive_internal.o $(CFLAGS)
	@$(CC) -c libNeoAppleArchive/neo_aa_stream.c -o build/obj/neo_aa_stream.o $(CFLAGS)
	@$(CC) -c libNeoAppleArchive/libNeoAppleArchive.c -o build/obj/libNeoAppleArchive.o $(CFLAGS)
	@if [ "$(EXCLUDE_AEA_SUPPORT)" != "1" ]; then \
		$(CC) -c libNeoAppleArchive/neo_aea_archive.c -o build/obj/neo_aea_archive.o $(CFLAGS); \
		$(CC) -c libNeoAppleArchive/asn1parse.c -o build/obj/asn1parse.o $(CFLAGS); \
	fi
	@ar rcs build/usr/lib/libNeoAppleArchive.a build/obj/*.o
	@ # TODO: Build shared libraries for Windows/Mac/Linux/Others

$(libzbitmapBuildDir):
	@echo "Creating libzbitmap Directory"
	mkdir -p build/libzbitmap/lib/ build/libzbitmap/include/

$(buildDir):
	@echo "Creating Build Directory"
	mkdir -p build/usr/lib
	mkdir -p build/usr/bin
	mkdir -p build/obj
	mkdir -p build/lzfse
	mkdir -p build/libzbitmap/lib/ build/libzbitmap/include/