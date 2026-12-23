BLOOD ?= $(HOME)/.blood/bin/blood

.PHONY: all check test test-debug lint clean

all: check test

check:
	$(BLOOD) check wasm

test:
	$(BLOOD) test wasm --release

test-debug:
	$(BLOOD) test wasm

lint:
	$(BLOOD) lint wasm

clean:
	rm -rf .blood wasm/.blood target
