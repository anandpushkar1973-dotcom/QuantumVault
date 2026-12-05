.PHONY: all test test-c test-rust build demo clean

all: test build

test-c:
	$(MAKE) -C crypto test

test-rust:
	cd fuse-vault && cargo test

test: test-c test-rust

build:
	cd fuse-vault && cargo build

demo:
	./demo.sh

clean:
	$(MAKE) -C crypto clean
	cd fuse-vault && cargo clean