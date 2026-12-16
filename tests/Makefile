buildDir = build
OS := $(shell if [ -n "$$OS" ]; then echo "$$OS"; else uname; fi)
CFLAGS += -fPIC -Wall -pedantic -Wextra -I../libNeoAppleArchive -I/opt/homebrew/opt/openssl@3/include
ifeq ($(OS),Darwin) 
  CC ?= clang
else
  CC ?= gcc
endif

ifeq ($(OS),Windows_NT) 
  # AddressSanitizer not available on Windows under ucrt64
else
  CFLAGS += -g -fsanitize=address
endif

NEOAPPLEARCHIVE_DIR = ../

output: $(buildDir)
	@ # Build libNeoAppleArchive submodule
	@echo "building libNeoAppleArchive..."
	$(MAKE) -C $(NEOAPPLEARCHIVE_DIR)

	@ # Build tests
	@echo "building tests..."
	@$(CC) *.c -L../build/usr/lib -L../build/lzfse/lib -L../build/libzbitmap/lib -L/opt/homebrew/opt/openssl@3/lib -o build/tests -llzfse -lzbitmap -lNeoAppleArchive -lz -llzma -lssl -lcrypto $(CFLAGS)

$(buildDir):
	@echo "Creating Build Directory"
	mkdir -p build/obj