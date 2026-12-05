# Wi-Fi Audit Toolkit - build/install helper
#
# Common usage:
#   make check
#   sudo make install
#   make deb
#
SHELL := /bin/bash

VERSION ?= 1.0.0
PKGNAME := wifi-audit
MAINTAINER ?= Wi-Fi Audit Toolkit <maintainer@example.com>
PYTHON ?= python3
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
DATADIR ?= $(PREFIX)/share/wifi-audit
SUDO ?= $(shell if [ "$$(id -u)" -eq 0 ]; then echo ""; else echo sudo; fi)
DESTDIR ?=

SOURCES := $(wildcard *.py)
DOCS := README.md

.DEFAULT_GOAL := help

.PHONY: help all check deps install uninstall deb clean run

help:
	@echo "Wi-Fi Audit Toolkit $(VERSION)"
	@echo ""
	@echo "  make check             verify Python 3.8+ and syntax"
	@echo "  sudo make install      install to $(PREFIX) (command: wifi-audit)"
	@echo "  sudo make uninstall    remove installed files"
	@echo "  make deps              install Kali/Debian runtime dependencies"
	@echo "  make deb               build dist/$(PKGNAME)_$(VERSION)_all.deb"
	@echo "  make clean             remove build artifacts"
	@echo "  make run               run from this source directory"
	@echo ""
	@echo "Override PREFIX, PYTHON or DESTDIR as needed."

all: check

check:
	@$(PYTHON) -c "import sys; assert sys.version_info >= (3, 8), 'Python 3.8+ is required'; print('Python %d.%d' % sys.version_info[:2])"
	@$(PYTHON) -c "import ast, glob; files = sorted(glob.glob('*.py')); [ast.parse(open(f, encoding='utf-8').read(), filename=f) for f in files]; print('Syntax OK (%d files)' % len(files))"

deps:
	$(SUDO) apt-get update
	$(SUDO) apt-get install -y --no-install-recommends \
		make python3 aircrack-ng iw wireless-tools hashcat \
		hcxdumptool hcxtools reaver pixiewps

install: check
	install -d "$(DESTDIR)$(DATADIR)"
	install -m 0644 $(SOURCES) $(DOCS) "$(DESTDIR)$(DATADIR)/"
	install -d "$(DESTDIR)$(BINDIR)"
	sed 's|@DATADIR@|$(DATADIR)|g' packaging/wifi-audit.in > "$(DESTDIR)$(BINDIR)/wifi-audit"
	chmod 0755 "$(DESTDIR)$(BINDIR)/wifi-audit"
	@echo "Installed. Run: sudo $(BINDIR)/wifi-audit --help"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/wifi-audit"
	rm -rf "$(DESTDIR)$(DATADIR)"
	@echo "Removed wifi-audit from $(DESTDIR)$(PREFIX)."

deb: check
	rm -rf build/deb
	$(MAKE) install DESTDIR="$(CURDIR)/build/deb" PREFIX=/usr
	install -d build/deb/DEBIAN dist
	install -d build/deb/usr/share/doc/$(PKGNAME)
	install -m 0644 README.md build/deb/usr/share/doc/$(PKGNAME)/README.md
	sed -e 's|@VERSION@|$(VERSION)|g' \
		-e 's|@MAINTAINER@|$(MAINTAINER)|g' \
		packaging/control.in > build/deb/DEBIAN/control
	printf 'Installed-Size: %s\n' "$$(du -sk build/deb/usr | cut -f1)" >> build/deb/DEBIAN/control
	dpkg-deb --build --root-owner-group build/deb dist/$(PKGNAME)_$(VERSION)_all.deb
	@echo "Built: dist/$(PKGNAME)_$(VERSION)_all.deb"
	@echo "Install with: sudo apt install ./dist/$(PKGNAME)_$(VERSION)_all.deb"

clean:
	rm -rf build dist __pycache__
	@find . -name '*.pyc' -delete

run:
	$(PYTHON) main.py
