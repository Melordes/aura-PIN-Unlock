# pinauth — system install (FHS)
#   make
#   sudo make install
#   sudo make uninstall
#
# Staged package build:
#   make DESTDIR=/tmp/stage install

PREFIX      ?= /usr
BINDIR      := $(PREFIX)/bin
LIBDIR      := $(PREFIX)/lib
SECURITYDIR := $(PREFIX)/lib/security
SHAREDIR    := $(PREFIX)/share/pinauth
APPSDIR     := $(PREFIX)/share/applications
ICONDIR     := $(PREFIX)/share/icons/hicolor/scalable/apps
DOCDIR      := $(PREFIX)/share/doc/pinauth
POLKITDIR   := $(PREFIX)/share/polkit-1/actions
SYSCONFDIR  ?= /etc/security/pinauth
STATEDIR    ?= /var/lib/pinauth

# Expand PREFIX for embedded scripts (must be absolute path at install time)
PREFIX_ABS  := $(abspath $(PREFIX))
LIBDIR_ABS  := $(PREFIX_ABS)/lib
BINDIR_ABS  := $(PREFIX_ABS)/bin

CC      ?= gcc
CFLAGS  ?= -O2 -fPIC -Wall -Wextra -D_GNU_SOURCE
LDFLAGS ?= -shared
PAMLIBS := -lpam
HELPER_CFLAGS ?= -O2 -Wall -Wextra -D_GNU_SOURCE -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2
HELPER_LDFLAGS ?= -pie -Wl,-z,relro,-z,now

VERSION := 0.2.0
INSTALL_CHECK_STAGE ?= /tmp/pinauth-install-check

.PHONY: all clean test install uninstall install-check version

all: build/pam_pinauth.so build/pinauth-verify-helper

version:
	@echo $(VERSION)

test:
	PYTHONPATH=src python3 tests/test_security.py -v

build/pam_pinauth.so: src/pam/pam_pinauth.c
	mkdir -p build
	$(CC) $(CFLAGS) -DPINAUTH_HELPER=\"$(LIBDIR_ABS)/pinauth/verify-helper\" \
		$< -o $@ $(LDFLAGS) $(PAMLIBS)

build/pinauth-verify-helper: src/helper/pinauth_verify_helper.c
	mkdir -p build
	$(CC) $(HELPER_CFLAGS) -DPINAUTH_VERIFY=\"$(LIBDIR_ABS)/pinauth/verify\" \
		$< -o $@ $(HELPER_LDFLAGS)

clean:
	rm -rf build
	find src -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true

install: all
	@echo ">>> Installing pinauth $(VERSION) → $(DESTDIR)$(PREFIX)"
	# Directories
	install -d $(DESTDIR)$(BINDIR)
	install -d $(DESTDIR)$(LIBDIR)/pinauth/pinauth
	install -d $(DESTDIR)$(LIBDIR)/pinauth/pinauth_gui
	install -d $(DESTDIR)$(SECURITYDIR)
	install -d $(DESTDIR)$(SHAREDIR)/pam.d
	install -d $(DESTDIR)$(SHAREDIR)/plasma-lockscreen
	install -d $(DESTDIR)$(SHAREDIR)/sddm-theme/pinauth
	install -d $(DESTDIR)$(DOCDIR)
	install -d $(DESTDIR)$(APPSDIR)
	install -d $(DESTDIR)$(ICONDIR)
	install -d $(DESTDIR)$(POLKITDIR)
	install -d $(DESTDIR)$(SYSCONFDIR)/users
	install -d $(DESTDIR)$(SYSCONFDIR)/backups
	install -d $(DESTDIR)$(STATEDIR)/faillock

	# Core Python (CLI)
	install -m 644 src/pinauth/__init__.py $(DESTDIR)$(LIBDIR)/pinauth/pinauth/
	install -m 644 src/pinauth/common.py   $(DESTDIR)$(LIBDIR)/pinauth/pinauth/
	install -m 644 src/pinauth/cli.py      $(DESTDIR)$(LIBDIR)/pinauth/pinauth/
	install -m 644 src/pinauth/desktop.py  $(DESTDIR)$(LIBDIR)/pinauth/pinauth/

	# GUI
	install -m 644 src/pinauth_gui/__init__.py $(DESTDIR)$(LIBDIR)/pinauth/pinauth_gui/
	install -m 644 src/pinauth_gui/__main__.py $(DESTDIR)$(LIBDIR)/pinauth/pinauth_gui/
	install -m 644 src/pinauth_gui/app.py      $(DESTDIR)$(LIBDIR)/pinauth/pinauth_gui/
	install -m 644 src/pinauth_gui/friendly.py $(DESTDIR)$(LIBDIR)/pinauth/pinauth_gui/
	install -m 644 src/pinauth_gui/runner.py   $(DESTDIR)$(LIBDIR)/pinauth/pinauth_gui/
	install -m 644 src/pinauth_gui/first_run.py $(DESTDIR)$(LIBDIR)/pinauth/pinauth_gui/
	install -m 644 src/pinauth_gui/wizard.py   $(DESTDIR)$(LIBDIR)/pinauth/pinauth_gui/

	# Verifier + PAM module + helpers
	install -m 755 src/verify/verify.py $(DESTDIR)$(LIBDIR)/pinauth/verify
	install -m 4755 build/pinauth-verify-helper \
		$(DESTDIR)$(LIBDIR)/pinauth/verify-helper
	install -m 755 build/pam_pinauth.so $(DESTDIR)$(SECURITYDIR)/pam_pinauth.so
	install -m 755 scripts/pinauth-lock-on-login.sh \
		$(DESTDIR)$(LIBDIR)/pinauth/pinauth-lock-on-login.sh

	# CLI launcher
	printf '%s\n' \
		'#!/usr/bin/python3' \
		'import sys' \
		'sys.path.insert(0, "$(LIBDIR_ABS)/pinauth")' \
		'from pinauth.cli import main' \
		'raise SystemExit(main())' \
		> $(DESTDIR)$(BINDIR)/pinauth
	chmod 755 $(DESTDIR)$(BINDIR)/pinauth

	# GUI launcher
	printf '%s\n' \
		'#!/usr/bin/env bash' \
		'set -euo pipefail' \
		'export PYTHONPATH="$(LIBDIR_ABS)/pinauth$${PYTHONPATH:+:$$PYTHONPATH}"' \
		'exec python3 -m pinauth_gui.app "$$@"' \
		> $(DESTDIR)$(BINDIR)/pinauth-gui
	chmod 755 $(DESTDIR)$(BINDIR)/pinauth-gui

	# Desktop entry + icon (fix Exec/Icon for system paths)
	sed -e 's|^Exec=.*|Exec=$(BINDIR_ABS)/pinauth-gui|' \
	    -e 's|^Icon=.*|Icon=pinauth|' \
	    data/pinauth-gui.desktop > $(DESTDIR)$(APPSDIR)/pinauth-gui.desktop
	chmod 644 $(DESTDIR)$(APPSDIR)/pinauth-gui.desktop
	install -m 644 data/icons/pinauth.svg $(DESTDIR)$(ICONDIR)/pinauth.svg

	# Polkit policy (friendly admin password dialog for the GUI)
	install -m 644 data/polkit/org.pinauth.policy \
		$(DESTDIR)$(POLKITDIR)/org.pinauth.policy

	# UI assets
	install -m 644 ui/plasma-lockscreen/*.qml $(DESTDIR)$(SHAREDIR)/plasma-lockscreen/
	install -m 644 ui/plasma-lockscreen/qmldir $(DESTDIR)$(SHAREDIR)/plasma-lockscreen/
	cp -a ui/sddm-theme/pinauth/. $(DESTDIR)$(SHAREDIR)/sddm-theme/pinauth/

	# Config + docs (never overwrite existing system config)
	install -m 644 config/config.example $(DESTDIR)$(SHAREDIR)/config.example
	if [ ! -f $(DESTDIR)$(SYSCONFDIR)/config ]; then \
		install -m 644 config/config.example $(DESTDIR)$(SYSCONFDIR)/config; \
	fi
	install -m 644 pam.d/*.auth-fragment $(DESTDIR)$(SHAREDIR)/pam.d/ 2>/dev/null || true
	install -m 644 README.md LICENSE \
		docs/SECURITY.md docs/PACKAGING.md docs/DESKTOP.md docs/INSTALL.md \
		$(DESTDIR)$(DOCDIR)/ 2>/dev/null || \
	install -m 644 README.md LICENSE docs/SECURITY.md docs/PACKAGING.md docs/DESKTOP.md \
		$(DESTDIR)$(DOCDIR)/

	# Secure directory modes (when installing for real, not just staging)
	chmod 700 $(DESTDIR)$(SYSCONFDIR)/users 2>/dev/null || true
	chmod 700 $(DESTDIR)$(SYSCONFDIR)/backups 2>/dev/null || true
	chmod 700 $(DESTDIR)$(STATEDIR)/faillock 2>/dev/null || true

	@echo ">>> Install complete."
	@echo "    pinauth      → $(DESTDIR)$(BINDIR)/pinauth"
	@echo "    pinauth-gui  → $(DESTDIR)$(BINDIR)/pinauth-gui"
	@echo "    PAM module   → $(DESTDIR)$(SECURITYDIR)/pam_pinauth.so"
	@echo "    PIN helper   → $(DESTDIR)$(LIBDIR)/pinauth/verify-helper (root 4755)"
	@echo "    Config       → $(DESTDIR)$(SYSCONFDIR)/config"
	@echo "    PIN unlock is NOT enabled until the user turns it on in the app."

uninstall:
	@echo ">>> Removing pinauth package files (keeps PINs/config unless PURGE=1)"
	rm -f $(DESTDIR)$(BINDIR)/pinauth
	rm -f $(DESTDIR)$(BINDIR)/pinauth-gui
	rm -f $(DESTDIR)$(SECURITYDIR)/pam_pinauth.so
	rm -f $(DESTDIR)$(APPSDIR)/pinauth-gui.desktop
	rm -f $(DESTDIR)$(ICONDIR)/pinauth.svg
	rm -f $(DESTDIR)$(POLKITDIR)/org.pinauth.policy
	rm -rf $(DESTDIR)$(LIBDIR)/pinauth
	rm -rf $(DESTDIR)$(SHAREDIR)
	rm -rf $(DESTDIR)$(DOCDIR)
ifeq ($(PURGE),1)
	@echo ">>> PURGE=1: removing config and PIN store"
	rm -rf $(DESTDIR)$(SYSCONFDIR)
	rm -rf $(DESTDIR)$(STATEDIR)
else
	@echo "    Kept user data: $(SYSCONFDIR) and $(STATEDIR)"
	@echo "    Full wipe: sudo make uninstall PURGE=1"
endif
	@echo ">>> Uninstall complete. Note: PAM hooks are not removed;"
	@echo "    run: sudo pinauth disable --target plasma  (before uninstall if possible)"

# Smoke-test staged install layout
install-check: all
	rm -rf "$(INSTALL_CHECK_STAGE)"
	$(MAKE) DESTDIR="$(INSTALL_CHECK_STAGE)" PREFIX=/usr install
	test -x "$(INSTALL_CHECK_STAGE)/usr/bin/pinauth"
	test -x "$(INSTALL_CHECK_STAGE)/usr/bin/pinauth-gui"
	test -f "$(INSTALL_CHECK_STAGE)/usr/lib/security/pam_pinauth.so"
	test -f "$(INSTALL_CHECK_STAGE)/usr/lib/pinauth/verify"
	test -u "$(INSTALL_CHECK_STAGE)/usr/lib/pinauth/verify-helper"
	test -x "$(INSTALL_CHECK_STAGE)/usr/lib/pinauth/verify-helper"
	test "$$(stat -c '%a' "$(INSTALL_CHECK_STAGE)/usr/lib/pinauth/verify-helper")" = 4755
	strings "$(INSTALL_CHECK_STAGE)/usr/lib/security/pam_pinauth.so" | \
		grep -q '/usr/lib/pinauth/verify-helper'
	grep -q 'pam_pinauth.so' "$(INSTALL_CHECK_STAGE)/usr/share/pinauth/pam.d/kde.auth-fragment"
	grep -q 'pam_pinauth.so' "$(INSTALL_CHECK_STAGE)/usr/share/pinauth/pam.d/plasmalogin.auth-fragment"
	test -f "$(INSTALL_CHECK_STAGE)/usr/lib/pinauth/pinauth/cli.py"
	test -f "$(INSTALL_CHECK_STAGE)/usr/lib/pinauth/pinauth_gui/app.py"
	test -f "$(INSTALL_CHECK_STAGE)/usr/lib/pinauth/pinauth_gui/wizard.py"
	test -f "$(INSTALL_CHECK_STAGE)/usr/lib/pinauth/pinauth_gui/first_run.py"
	test -f "$(INSTALL_CHECK_STAGE)/usr/share/applications/pinauth-gui.desktop"
	test -f "$(INSTALL_CHECK_STAGE)/usr/share/icons/hicolor/scalable/apps/pinauth.svg"
	test -f "$(INSTALL_CHECK_STAGE)/usr/share/polkit-1/actions/org.pinauth.policy"
	test -f "$(INSTALL_CHECK_STAGE)/usr/share/pinauth/plasma-lockscreen/PinNumpad.qml"
	test -f "$(INSTALL_CHECK_STAGE)/usr/share/pinauth/sddm-theme/pinauth/Main.qml"
	test -f "$(INSTALL_CHECK_STAGE)/etc/security/pinauth/config"
	# policy points at the installed CLI
	grep -q '/usr/bin/pinauth' "$(INSTALL_CHECK_STAGE)/usr/share/polkit-1/actions/org.pinauth.policy"
	@echo ">>> install-check OK"
	# Quick CLI smoke (staged PYTHONPATH)
	PYTHONPATH="$(INSTALL_CHECK_STAGE)/usr/lib/pinauth" \
		python3 -c "from pinauth.cli import main; import sys; sys.argv=['pinauth','--version']; \
		raise SystemExit(0 if True else 1)"
	@echo ">>> module import OK"
