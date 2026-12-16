CARGO ?= cargo
TARGET ?= x86_64-unknown-linux-musl
# El chkpwd va glibc dinamico a proposito: necesita NSS y libcrypt
# del sistema, igual que el helper de C. Musl estatico rompería NSS.
GLIBC_TARGET ?= x86_64-unknown-linux-gnu

.PHONY: all build build-musl build-chkpwd build-pkg fmt fmt-check clippy test check

all: check

build:
	$(CARGO) build --workspace

build-musl:
	$(CARGO) build --release --target $(TARGET) -p coli-getty

build-chkpwd:
	$(CARGO) build --release --target $(GLIBC_TARGET) -p coli-chkpwd

build-pkg:
	$(CARGO) build --release --target $(TARGET) -p coli-pkg

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

test:
	$(CARGO) test --workspace

check: fmt-check clippy test
