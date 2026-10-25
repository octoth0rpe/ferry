# Installs ferry for every user on the machine (for example a dedicated
# service user), not just into ~/.cargo/bin.
#
#   make install                     # /usr/local/bin/ferry and the man page
#   make install PREFIX=/opt/ferry
#   make uninstall
#
# cargo runs as you; only the copy uses sudo, and only when the destination
# isn't writable. Under `sudo make install` it copies what `make` built.

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man/man1

BIN := target/release/ferry

# The nearest existing directory decides whether sudo is needed.
writable = $(shell d=$(1); while [ ! -e "$$d" ]; do d=$$(dirname "$$d"); done; test -w "$$d" && echo yes)
SUDO ?= $(if $(and $(call writable,$(DESTDIR)$(BINDIR)),$(call writable,$(DESTDIR)$(MANDIR))),,sudo)

.PHONY: all build install uninstall

all: build

build:
ifeq ($(shell id -u),0)
	@test -x $(BIN) || { echo "Run 'make' as yourself first, so cargo doesn't run as root."; exit 1; }
else
	cargo build --release --locked
endif

install: build
	$(SUDO) install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(MANDIR)
	$(SUDO) install -m 755 $(BIN) $(DESTDIR)$(BINDIR)/ferry
	$(SUDO) install -m 644 doc/ferry.1 $(DESTDIR)$(MANDIR)/ferry.1

uninstall:
	$(SUDO) rm -f $(DESTDIR)$(BINDIR)/ferry $(DESTDIR)$(MANDIR)/ferry.1
