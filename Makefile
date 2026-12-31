# Build, sign, package and install kido. `make help` lists the targets.
# Written for the GNU Make 3.81 that ships with macOS.

# Optional untracked local overrides (e.g. SIGN_IDENTITY, DEVELOPER_ID, PREFIX).
-include Makefile.local

GO          ?= go
CARGO       ?= cargo
CODESIGN    ?= codesign
HOST_OS     := $(shell $(GO) env GOHOSTOS 2>/dev/null || uname -s | tr A-Z a-z)
HOST_ARCH   := $(shell $(GO) env GOHOSTARCH 2>/dev/null || uname -m | sed 's/aarch64/arm64/;s/x86_64/amd64/')
TARGET_OS   ?= $(if $(GOOS),$(GOOS),$(HOST_OS))
TARGET_ARCH ?= $(if $(GOARCH),$(GOARCH),$(HOST_ARCH))
HAVE_VULKAN_HDR    := $(shell test -f /usr/include/vulkan/vulkan.h && echo yes || echo no)
BUILD_VK_WORKER    ?= yes
REQUIRE_VK_WORKER  ?= 0
BUILD_LINUX_AGENTS ?= yes
STRIP              ?= strip
ENABLE_AIR2        ?= 0
PREFIX      ?= /usr/local
DESTDIR     ?=
# Where builds and release archives go.
OUT     ?= bin
DISTDIR ?= dist

# A tag's leading "v" is dropped (v0.1.0 -> 0.1.0). Falls back to the version of the last build, so
# a later `sudo make install` (where git refuses a checkout owned by another user) neither changes
# the version nor rebuilds as root.
VERSION ?= $(shell v=$$(git describe --always --dirty 2>/dev/null) && echo "$${v\#v}" || cat $(OUT)/.version 2>/dev/null || echo 0.0.0-dev)

# A development QEMU that kido falls back to after $KIDO_QEMU and the one `kido setup` installs
# (internal/setup.DevQEMU); none by default.
DEV_QEMU ?=
# Likewise a development kido-vmm (internal/runtime.DevVMM); installs use libexec/kido/kido-vmm.
DEV_VMM ?=

# macOS code signing tiers for `make sign` (highest priority first):
#   1. DEVELOPER_ID="Developer ID Application: NAME (TEAMID)"
#      Release signing with the hardened runtime and a secure timestamp.
#   2. SIGN_IDENTITY="Apple Development: NAME (TEAMID)" (or 40-hex SHA-1 hash)
#      Stable local dev signing (no hardened runtime or timestamp) so macOS
#      Local Network privacy stays stable across rebuilds.
#   3. Both empty: ad-hoc signing (`--sign -`), the zero-config default.
# Set via environment variables, command-line overrides, or untracked Makefile.local.
DEVELOPER_ID   ?=
SIGN_IDENTITY  ?=
SIGN_ID_PREFIX ?= sh.kido.
export DEVELOPER_ID SIGN_IDENTITY SIGN_ID_PREFIX

LINUX_AGENT_TARGETS :=
ifeq ($(BUILD_LINUX_AGENTS),yes)
LINUX_AGENT_TARGETS := $(OUT)/kido-agent-linux $(OUT)/kido-agent-linux-amd64
endif

ifeq ($(TARGET_OS),darwin)
BINARIES      := kido kido-d kido-agent kido-vmm
BUILD_TARGETS := $(OUT)/kido $(OUT)/kido-d $(OUT)/kido-agent $(OUT)/kido-vmm $(LINUX_AGENT_TARGETS)
ifeq ($(TARGET_ARCH),arm64)
BINARIES      += kido-vmm-hvf kido-metal-worker
BUILD_TARGETS += $(OUT)/kido-vmm-hvf $(OUT)/kido-metal-worker
endif
SIGN_DEP      := sign
KIDO_ENV      := GOOS=$(TARGET_OS) GOARCH=$(TARGET_ARCH)
HAVE_VMM      := yes
else ifeq ($(TARGET_OS)-$(TARGET_ARCH),linux-arm64)
BINARIES      := kido kido-d kido-agent kido-vmm kido-wl-sink
BUILD_TARGETS := $(OUT)/kido $(OUT)/kido-d $(OUT)/kido-agent $(OUT)/kido-vmm $(OUT)/kido-wl-sink $(LINUX_AGENT_TARGETS)
ifeq ($(HOST_OS)-$(HOST_ARCH)-$(HAVE_VULKAN_HDR),linux-arm64-yes)
BINARIES      += kido-probe
BUILD_TARGETS += $(OUT)/kido-probe
ifeq ($(BUILD_VK_WORKER),yes)
BINARIES      += kido-vk-worker
BUILD_TARGETS += $(OUT)/kido-vk-worker
endif
endif
SIGN_DEP      := build
KIDO_ENV      := CGO_ENABLED=0 GOOS=$(TARGET_OS) GOARCH=$(TARGET_ARCH)
HAVE_VMM      := yes
else ifeq ($(TARGET_OS)-$(TARGET_ARCH),linux-amd64)
BINARIES      := kido kido-d kido-agent kido-vmm kido-wl-sink
BUILD_TARGETS := $(OUT)/kido $(OUT)/kido-d $(OUT)/kido-agent $(OUT)/kido-vmm $(OUT)/kido-wl-sink $(LINUX_AGENT_TARGETS)
SIGN_DEP      := build
KIDO_ENV      := CGO_ENABLED=0 GOOS=$(TARGET_OS) GOARCH=$(TARGET_ARCH)
HAVE_VMM      := yes
else
BINARIES      := kido kido-agent
BUILD_TARGETS := $(OUT)/kido $(OUT)/kido-agent
SIGN_DEP      := build
KIDO_ENV      := CGO_ENABLED=0 GOOS=$(TARGET_OS) GOARCH=$(TARGET_ARCH)
HAVE_VMM      := no
endif

ifeq ($(HOST_OS),darwin)
TAR_FLAGS := --no-mac-metadata --no-xattrs --no-acls --uid 0 --gid 0 --uname root --gname wheel
else
TAR_FLAGS := --no-xattrs --no-acls --numeric-owner --owner=0 --group=0
endif

SHA256       := $(shell if command -v shasum >/dev/null 2>&1; then echo "shasum -a 256"; else echo "sha256sum"; fi)
ENTITLEMENTS := packaging/entitlements
REPO_ROOT       := $(abspath .)
PARENT_ROOT     := $(abspath ..)
CARGO_HOME_DIR  := $(if $(CARGO_HOME),$(CARGO_HOME),$(HOME)/.cargo)
RUSTUP_HOME_DIR := $(if $(RUSTUP_HOME),$(RUSTUP_HOME),$(HOME)/.rustup)
RUST_SYSROOT    := $(shell rustc --print sysroot 2>/dev/null)
RUST_REMAP_FLAGS := --remap-path-prefix=$(HOME)=/build --remap-path-prefix=$(CARGO_HOME_DIR)=/deps --remap-path-prefix=$(RUSTUP_HOME_DIR)=/toolchain --remap-path-prefix=$(PARENT_ROOT)=/ws --remap-path-prefix=$(REPO_ROOT)=/src $(if $(RUST_SYSROOT),--remap-path-prefix=$(RUST_SYSROOT)=/rustc,)
RUST_MUSL_LINK_FLAGS := -C linker-flavor=ld.lld -C link-self-contained=yes
C_RELEASE_FLAGS := -fvisibility=hidden -ffile-prefix-map=$(HOME)=/build -ffile-prefix-map=$(PARENT_ROOT)=/ws -ffile-prefix-map=$(REPO_ROOT)=/src
LLVM_OBJCOPY    := $(shell command -v llvm-objcopy 2>/dev/null || (test -x /opt/homebrew/opt/llvm/bin/llvm-objcopy && echo /opt/homebrew/opt/llvm/bin/llvm-objcopy) || (test -x /usr/local/opt/llvm/bin/llvm-objcopy && echo /usr/local/opt/llvm/bin/llvm-objcopy) || true)
LLVM_STRIP      := $(shell command -v llvm-strip 2>/dev/null || (test -x /opt/homebrew/opt/llvm/bin/llvm-strip && echo /opt/homebrew/opt/llvm/bin/llvm-strip) || (test -x /usr/local/opt/llvm/bin/llvm-strip && echo /usr/local/opt/llvm/bin/llvm-strip) || true)
# Strip an ELF binary safely for target arch $(2) (arm64|amd64). Only use host GNU
# objcopy/strip when target arch matches HOST_ARCH on Linux; use multi-arch LLVM or
# arch-prefixed binutils for foreign-arch ELFs, otherwise skip cleanly (Rust release
# strip = "symbols" already strips .symtab and DWARF).
STRIP_ELF        = \
	if [ -n "$(LLVM_OBJCOPY)" ]; then \
	  "$(LLVM_OBJCOPY)" --strip-all --remove-section=.comment --remove-section=.note.gnu.build-id "$(1)"; \
	elif [ -n "$(LLVM_STRIP)" ]; then \
	  "$(LLVM_STRIP)" --strip-all "$(1)"; \
	elif [ "$(HOST_OS)-$(HOST_ARCH)" = "linux-$(2)" ]; then \
	  if command -v objcopy >/dev/null 2>&1; then \
	    objcopy --strip-all --remove-section=.comment --remove-section=.note.gnu.build-id "$(1)"; \
	  elif command -v $(STRIP) >/dev/null 2>&1; then \
	    $(STRIP) --strip-all "$(1)"; \
	  fi; \
	elif [ "$(2)" = "arm64" ] && command -v aarch64-linux-gnu-objcopy >/dev/null 2>&1; then \
	  aarch64-linux-gnu-objcopy --strip-all --remove-section=.comment --remove-section=.note.gnu.build-id "$(1)"; \
	elif [ "$(2)" = "arm64" ] && command -v aarch64-linux-gnu-strip >/dev/null 2>&1; then \
	  aarch64-linux-gnu-strip --strip-all "$(1)"; \
	elif [ "$(2)" = "amd64" ] && command -v x86_64-linux-gnu-objcopy >/dev/null 2>&1; then \
	  x86_64-linux-gnu-objcopy --strip-all --remove-section=.comment --remove-section=.note.gnu.build-id "$(1)"; \
	elif [ "$(2)" = "amd64" ] && command -v x86_64-linux-gnu-strip >/dev/null 2>&1; then \
	  x86_64-linux-gnu-strip --strip-all "$(1)"; \
	fi
STRIP_MACHO      = $(STRIP) "$(1)" && $(CODESIGN) --force --sign - "$(1)"
LDFLAGS      := -s -w -buildid= -X main.version=$(VERSION) -X github.com/kido-sh/kido/internal/runtime.Version=$(VERSION) -X github.com/kido-sh/kido/internal/setup.DevQEMU=$(DEV_QEMU) -X github.com/kido-sh/kido/internal/runtime.DevVMM=$(DEV_VMM)
GOBUILD       = $(GO) build -trimpath -buildvcs=false -ldflags '$(LDFLAGS)'
GO_SOURCES   := $(shell find . -path ./.git -prune -o -name '*.go' -print) go.mod go.sum
AGENT_RS_SOURCES  := $(shell find agent-rs/src agent-rs/crates -name '*.rs' 2>/dev/null) agent-rs/Cargo.toml agent-rs/Cargo.lock agent-rs/.cargo/config.toml
VMM_LINUX_SOURCES := $(shell find vmm-linux/src vmm-linux/audio-ipc/src vmm-linux/display-ipc/src vmm-linux/wl-sink/src -name '*.rs' -o -name '*.m' -o -name '*.h' 2>/dev/null) vmm-linux/build.rs vmm-linux/Cargo.toml vmm-linux/Cargo.lock vmm-linux/audio-ipc/Cargo.toml vmm-linux/display-ipc/Cargo.toml vmm-linux/wl-sink/Cargo.toml vmm-linux/.cargo/config.toml $(VMM_EXTRA_SOURCES)
HAVE_AGENT   := $(wildcard agent/*.go)

BINDIR     = $(DESTDIR)$(PREFIX)/bin
LIBEXECDIR = $(DESTDIR)$(PREFIX)/libexec/kido
DOCDIR     = $(DESTDIR)$(PREFIX)/share/doc/kido

RELEASE_PUB       := internal/upgrade/release.pub
RELEASE_NAMESPACE := release@kido.sh

DIST_NAME    := kido-$(VERSION)-$(TARGET_OS)-$(TARGET_ARCH)
DIST_ROOT    := $(DISTDIR)/$(DIST_NAME)
DIST_TAR     := $(DISTDIR)/$(DIST_NAME).tar.gz

.PHONY: all build sign sign-status dist sign-dist install uninstall test test-vmm check-strip vet clean help kido-agent-linux kido-agent-linux-amd64 kido-launch FORCE

all: build

build: $(BUILD_TARGETS)

# Rewritten only when the version changes, so the binaries relink exactly then.
$(OUT)/.version: FORCE
	@mkdir -p $(OUT)
	@echo '$(VERSION)' | cmp -s - $@ || echo '$(VERSION)' > $@

$(OUT)/kido: $(GO_SOURCES) $(OUT)/.version
	$(KIDO_ENV) $(GOBUILD) -o $@ ./cmd/kido

$(OUT)/kido-d: $(GO_SOURCES) $(OUT)/.version
	$(KIDO_ENV) $(GOBUILD) -o $@ ./cmd/kido-d

ifeq ($(HAVE_AGENT),)
$(OUT)/kido-agent:
	@echo "note: ./agent has no Go files yet; skipping $@" >&2
else
$(OUT)/kido-agent: $(GO_SOURCES) $(OUT)/.version
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GOBUILD) -o $@ ./agent
endif

kido-agent-linux: $(OUT)/kido-agent-linux

$(OUT)/kido-agent-linux: $(AGENT_RS_SOURCES)
	@mkdir -p $(OUT)
	cd agent-rs && RUSTFLAGS="$(RUST_MUSL_LINK_FLAGS) $(RUST_REMAP_FLAGS)" $(CARGO) build --release --locked --target aarch64-unknown-linux-musl
	install -m 0755 agent-rs/target/aarch64-unknown-linux-musl/release/kido-agent $@
	@$(call STRIP_ELF,$@,arm64)

kido-agent-linux-amd64: $(OUT)/kido-agent-linux-amd64

$(OUT)/kido-agent-linux-amd64: $(AGENT_RS_SOURCES)
	@mkdir -p $(OUT)
	cd agent-rs && RUSTFLAGS="$(RUST_MUSL_LINK_FLAGS) $(RUST_REMAP_FLAGS)" $(CARGO) build --release --locked --target x86_64-unknown-linux-musl
	install -m 0755 agent-rs/target/x86_64-unknown-linux-musl/release/kido-agent $@
	@$(call STRIP_ELF,$@,amd64)

kido-launch: $(OUT)/kido-launch

$(OUT)/kido-launch: $(wildcard launch/*.c launch/*.h) launch/Makefile
	@mkdir -p $(OUT)
	$(MAKE) -C launch OUT="$(abspath $@)"


ifeq ($(TARGET_OS),darwin)
# The Virtualization.framework helper; `make sign` gives it com.apple.security.virtualization.
$(OUT)/kido-vmm: vmm/kido-vmm.m vmm/metal.m vmm/metal.h vmm/metal_checkpoint.m vmm/metal_checkpoint.h vmm/metal_graphics.m vmm/metal_graphics.h vmm/metal_display.m vmm/metal_display.h vmm/metal_iosurface.m vmm/metal_iosurface.h vmm/metal_raytracing.m vmm/metal_raytracing.h vmm/kmtl_chunk_hash.h vmm/kmtl_gfx_table.h vmm/kmtl_surface.c vmm/kmtl_surface.h vmm/kmtl_input.c vmm/kmtl_input.h vmm/kmtl_proto.h vmm/kmtl_shm.c vmm/kmtl_shm.h vmm/kmtl_hotplug.c vmm/kmtl_hotplug.h vmm/kmtl_trace.c vmm/kmtl_trace.h vmm/notify.c vmm/notify.h vmm/nat_proxy.c vmm/nat_proxy.h
	@mkdir -p $(OUT)
	xcrun clang -fobjc-arc -O2 $(C_RELEASE_FLAGS) -Wall -Wextra -Wno-unused-parameter -mmacosx-version-min=13.0 \
	  -framework AppKit -framework CoreServices -framework Foundation -framework GameController -framework Metal -framework QuartzCore -framework Virtualization -framework vmnet -o $@ vmm/kido-vmm.m vmm/metal.m vmm/metal_checkpoint.m vmm/metal_graphics.m vmm/metal_display.m vmm/metal_iosurface.m vmm/metal_raytracing.m vmm/kmtl_surface.c vmm/kmtl_input.c vmm/kmtl_shm.c vmm/kmtl_hotplug.c vmm/kmtl_trace.c vmm/notify.c vmm/nat_proxy.c
	@$(call STRIP_MACHO,$@)

# Native Hypervisor.framework MAP_PRIVATE CoW microVM helper; `make sign` gives it com.apple.security.hypervisor.
$(OUT)/kido-vmm-hvf: $(VMM_LINUX_SOURCES)
	@mkdir -p $(OUT)
	cd vmm-linux && RUSTFLAGS="$(RUST_REMAP_FLAGS)" $(CARGO) build --release --locked --bin kido-vmm
	install -m 0755 vmm-linux/target/release/kido-vmm $@
	@$(call STRIP_MACHO,$@)


# Native macOS Apple Silicon Metal UDS worker for kido-vmm-hvf.
$(OUT)/kido-metal-worker: vmm/kido-metal-worker.m vmm/metal.m vmm/metal.h vmm/metal_checkpoint.m vmm/metal_checkpoint.h vmm/metal_graphics.m vmm/metal_graphics.h vmm/metal_display.m vmm/metal_display.h vmm/metal_iosurface.m vmm/metal_iosurface.h vmm/metal_raytracing.m vmm/metal_raytracing.h vmm/kmtl_chunk_hash.h vmm/kmtl_gfx_table.h vmm/kmtl_surface.c vmm/kmtl_surface.h vmm/kmtl_input.c vmm/kmtl_input.h vmm/kmtl_proto.h vmm/kmtl_shm.c vmm/kmtl_shm.h vmm/kmtl_hotplug.c vmm/kmtl_hotplug.h vmm/kmtl_trace.c vmm/kmtl_trace.h vmm-linux/gpu-worker/core/kmtl_core_display.c vmm-linux/gpu-worker/core/kmtl_core_display.h
	@mkdir -p $(OUT)
	xcrun clang -fobjc-arc -O2 $(C_RELEASE_FLAGS) -Wall -Wextra -Werror -Wno-unused-parameter -mmacosx-version-min=13.0 \
	  -framework AppKit -framework CoreServices -framework Foundation -framework GameController -framework Metal -framework QuartzCore -framework Virtualization -o $@ \
	  vmm/kido-metal-worker.m vmm/metal.m vmm/metal_checkpoint.m vmm/metal_graphics.m vmm/metal_display.m vmm/metal_iosurface.m vmm/metal_raytracing.m \
	  vmm/kmtl_surface.c vmm/kmtl_input.c vmm/kmtl_shm.c vmm/kmtl_hotplug.c vmm/kmtl_trace.c vmm-linux/gpu-worker/core/kmtl_core_display.c
	@$(call STRIP_MACHO,$@)
else ifeq ($(TARGET_OS)-$(TARGET_ARCH),linux-arm64)
$(OUT)/kido-vmm: $(VMM_LINUX_SOURCES)
	@mkdir -p $(OUT)
	cd vmm-linux && RUSTFLAGS="$(RUST_MUSL_LINK_FLAGS) $(RUST_REMAP_FLAGS)" $(CARGO) build --release --locked --target aarch64-unknown-linux-musl --bin kido-vmm
	install -m 0755 vmm-linux/target/aarch64-unknown-linux-musl/release/kido-vmm $@
	@$(call STRIP_ELF,$@,arm64)
$(OUT)/kido-wl-sink: $(VMM_LINUX_SOURCES)
	@mkdir -p $(OUT)
	cd vmm-linux && RUSTFLAGS="$(RUST_MUSL_LINK_FLAGS) $(RUST_REMAP_FLAGS)" $(CARGO) build --release --locked --target aarch64-unknown-linux-musl -p kido-wl-sink --bin kido-wl-sink
	install -m 0755 vmm-linux/target/aarch64-unknown-linux-musl/release/kido-wl-sink $@
	@$(call STRIP_ELF,$@,arm64)
ifeq ($(HOST_OS)-$(HOST_ARCH)-$(HAVE_VULKAN_HDR),linux-arm64-yes)
$(OUT)/kido-probe: vmm-linux/kido-probe/kido-probe.c vmm-linux/kido-probe/Makefile
	@mkdir -p $(OUT)
	$(MAKE) -C vmm-linux/kido-probe OUT="$(abspath $@)"
ifeq ($(BUILD_VK_WORKER),yes)
$(OUT)/kido-vk-worker: $(wildcard vmm-linux/vk-worker/*.c vmm-linux/vk-worker/*.h vmm-linux/gpu-worker/core/*.c vmm-linux/gpu-worker/core/*.h vmm-linux/gpu-worker/backends/vk_common/*.c vmm-linux/gpu-worker/backends/vk_common/*.h) vmm-linux/vk-worker/Makefile vmm-linux/gpu-worker/Makefile vmm/kmtl_proto.h vmm/kmtl_shm.c vmm/kmtl_shm.h vmm/kmtl_surface.c vmm/kmtl_surface.h vmm/kmtl_chunk_hash.h
	@mkdir -p $(OUT)
	$(MAKE) -C vmm-linux/vk-worker $(if $(ENABLE_AIR2),ENABLE_AIR2=$(ENABLE_AIR2),) OUT="$(abspath $@)"
endif
endif
else ifeq ($(TARGET_OS)-$(TARGET_ARCH),linux-amd64)
$(OUT)/kido-vmm: $(VMM_LINUX_SOURCES)
	@mkdir -p $(OUT)
	cd vmm-linux && RUSTFLAGS="$(RUST_MUSL_LINK_FLAGS) $(RUST_REMAP_FLAGS)" $(CARGO) build --release --locked --target x86_64-unknown-linux-musl --bin kido-vmm
	install -m 0755 vmm-linux/target/x86_64-unknown-linux-musl/release/kido-vmm $@
	@$(call STRIP_ELF,$@,amd64)
$(OUT)/kido-wl-sink: $(VMM_LINUX_SOURCES)
	@mkdir -p $(OUT)
	cd vmm-linux && RUSTFLAGS="$(RUST_MUSL_LINK_FLAGS) $(RUST_REMAP_FLAGS)" $(CARGO) build --release --locked --target x86_64-unknown-linux-musl -p kido-wl-sink --bin kido-wl-sink
	install -m 0755 vmm-linux/target/x86_64-unknown-linux-musl/release/kido-wl-sink $@
	@$(call STRIP_ELF,$@,amd64)
endif

ifeq ($(TARGET_OS),darwin)
sign: build
	@set -e; \
	tmp=""; \
	cleanup() { if [ -n "$$tmp" ]; then rm -f "$$tmp"; tmp=""; fi; }; \
	trap cleanup EXIT; \
	trap 'cleanup; exit 129' HUP; \
	trap 'cleanup; exit 130' INT; \
	trap 'cleanup; exit 143' TERM; \
	for name in $(BINARIES); do \
	  bin="$(OUT)/$$name"; \
	  if [ ! -f "$$bin" ]; then echo "note: $$bin was not built; not signing it" >&2; continue; fi; \
	  set -- --force --identifier "$${SIGN_ID_PREFIX}$$name"; \
	  if [ -f "$(ENTITLEMENTS)/$$name.entitlements" ]; then set -- "$$@" --entitlements "$(ENTITLEMENTS)/$$name.entitlements"; fi; \
	  if [ -n "$$DEVELOPER_ID" ]; then \
	    set -- "$$@" --sign "$$DEVELOPER_ID" --options runtime --timestamp; \
	  elif [ -n "$$SIGN_IDENTITY" ]; then \
	    set -- "$$@" --sign "$$SIGN_IDENTITY"; \
	  else \
	    set -- "$$@" --sign -; \
	  fi; \
	  tmp="$$bin.sign.tmp.$$$$"; \
	  rm -f "$$tmp"; \
	  cp -p "$$bin" "$$tmp"; \
	  echo "$(CODESIGN) $$* $$bin"; \
	  "$(CODESIGN)" "$$@" "$$tmp"; \
	  "$(CODESIGN)" --verify --strict "$$tmp"; \
	  mv -f "$$tmp" "$$bin"; \
	  tmp=""; \
	done

sign-status:
	@set -e; \
	if [ -n "$$DEVELOPER_ID" ]; then \
	  echo "mode:     release (DEVELOPER_ID: hardened runtime + timestamp)"; \
	  echo "identity: $$DEVELOPER_ID"; \
	  if [ -n "$$SIGN_IDENTITY" ]; then echo "note:     DEVELOPER_ID takes precedence over SIGN_IDENTITY"; fi; \
	elif [ -n "$$SIGN_IDENTITY" ]; then \
	  echo "mode:     local-dev (SIGN_IDENTITY: stable local identity)"; \
	  echo "identity: $$SIGN_IDENTITY"; \
	else \
	  echo "mode:     ad-hoc (--sign -; CDHash changes on every rebuild)"; \
	  echo "identity: -"; \
	fi; \
	echo "prefix:   $${SIGN_ID_PREFIX}"; \
	if [ -f Makefile.local ]; then echo "config:   Makefile.local (loaded)"; \
	else echo "config:   Makefile.local (not present)"; fi; \
	for name in $(BINARIES); do \
	  bin="$(OUT)/$$name"; \
	  if [ ! -f "$$bin" ]; then echo "$$bin: not built"; continue; fi; \
	  if "$(CODESIGN)" --verify --strict "$$bin" >/dev/null 2>&1; then ver="valid"; else ver="INVALID"; fi; \
	  info=$$("$(CODESIGN)" -dvv "$$bin" 2>&1 || true); \
	  id=$$(printf '%s\n' "$$info" | sed -n 's/^Identifier=//p' | head -n 1); \
	  auth=$$(printf '%s\n' "$$info" | sed -n 's/^Authority=//p' | head -n 1); \
	  sig=$$(printf '%s\n' "$$info" | sed -n 's/^Signature=//p' | head -n 1); \
	  team=$$(printf '%s\n' "$$info" | sed -n 's/^TeamIdentifier=//p' | head -n 1); \
	  flags=$$(printf '%s\n' "$$info" | sed -n 's/^CodeDirectory .* flags=\([^ ]*\).*/\1/p' | head -n 1); \
	  signer="$${auth:-$${sig:-unsigned}}"; \
	  echo "$$bin: $$ver | id=$${id:-none} | signer=$$signer | team=$${team:-none} | flags=$${flags:-none}"; \
	done; \
	if [ -z "$$DEVELOPER_ID" ] && [ -z "$$SIGN_IDENTITY" ]; then \
	  echo "hint:     set SIGN_IDENTITY in env or untracked Makefile.local (see: security find-identity -v -p codesigning)"; \
	fi
else
sign: build
	@echo "note: codesign is macOS-only; skipping sign for $(TARGET_OS)/$(TARGET_ARCH)" >&2

sign-status:
	@echo "note: codesign is macOS-only; target is $(TARGET_OS)/$(TARGET_ARCH)" >&2
endif

# The release assets: the versioned tarball, install.sh and their SHA256SUMS.
dist: $(SIGN_DEP)
	@if [ ! -f $(OUT)/kido-agent ]; then echo "error: $(OUT)/kido-agent is missing; a release needs the guest agent" >&2; exit 1; fi
	rm -rf $(DIST_ROOT)
	install -d $(DIST_ROOT)/bin $(DIST_ROOT)/libexec/kido $(DIST_ROOT)/share/doc/kido
	install -m 0755 $(OUT)/kido $(DIST_ROOT)/bin/kido
	install -m 0755 $(OUT)/kido-agent $(DIST_ROOT)/libexec/kido/kido-agent
ifeq ($(BUILD_LINUX_AGENTS),yes)
	@for a in kido-agent-linux kido-agent-linux-amd64; do \
	  if [ ! -f "$(OUT)/$$a" ]; then echo "error: $(OUT)/$$a is missing; a release needs the static Linux guest agents" >&2; exit 1; fi; \
	  install -m 0755 "$(OUT)/$$a" "$(DIST_ROOT)/libexec/kido/$$a"; \
	done
else
	@for a in kido-agent-linux kido-agent-linux-amd64; do \
	  if [ -f "$(OUT)/$$a" ]; then install -m 0755 "$(OUT)/$$a" "$(DIST_ROOT)/libexec/kido/$$a"; fi; \
	done
endif
ifeq ($(HAVE_VMM),yes)
	install -m 0755 $(OUT)/kido-vmm $(DIST_ROOT)/libexec/kido/kido-vmm
endif
ifeq ($(TARGET_OS),darwin)
	install -m 0755 $(OUT)/kido-d $(DIST_ROOT)/bin/kido-d
	@if [ -f "$(OUT)/kido-vmm-hvf" ]; then install -m 0755 "$(OUT)/kido-vmm-hvf" "$(DIST_ROOT)/libexec/kido/kido-vmm-hvf"; fi
ifeq ($(TARGET_ARCH),arm64)
	@if [ ! -f "$(OUT)/kido-metal-worker" ]; then echo "error: $(OUT)/kido-metal-worker is missing; a darwin/arm64 release needs the Metal worker" >&2; exit 1; fi
	install -m 0755 "$(OUT)/kido-metal-worker" "$(DIST_ROOT)/libexec/kido/kido-metal-worker"
endif
endif
ifeq ($(TARGET_OS)-$(TARGET_ARCH),linux-arm64)
	install -m 0755 $(OUT)/kido-d $(DIST_ROOT)/bin/kido-d
	@if [ "$(REQUIRE_VK_WORKER)" = "1" ] && [ ! -f "$(OUT)/kido-vk-worker" ]; then \
	  echo "error: $(OUT)/kido-vk-worker is missing (install libvulkan-dev and rebuild on linux/arm64)" >&2; exit 1; \
	fi
	@if [ -f "$(OUT)/kido-wl-sink" ]; then install -m 0755 "$(OUT)/kido-wl-sink" "$(DIST_ROOT)/libexec/kido/kido-wl-sink"; fi
	@if [ -f "$(OUT)/kido-probe" ]; then install -m 0755 "$(OUT)/kido-probe" "$(DIST_ROOT)/libexec/kido/kido-probe"; fi
	@if [ -f "$(OUT)/kido-vk-worker" ]; then \
	  install -m 0755 "$(OUT)/kido-vk-worker" "$(DISTDIR)/kido-vk-worker-$(VERSION)-linux-arm64"; \
	else \
	  echo "warning: $(OUT)/kido-vk-worker not built; standalone kido-vk-worker asset omitted" >&2; \
	fi
else ifeq ($(TARGET_OS)-$(TARGET_ARCH),linux-amd64)
	install -m 0755 $(OUT)/kido-d $(DIST_ROOT)/bin/kido-d
	@if [ -f "$(OUT)/kido-wl-sink" ]; then install -m 0755 "$(OUT)/kido-wl-sink" "$(DIST_ROOT)/libexec/kido/kido-wl-sink"; fi
endif
	install -m 0644 README.md $(DIST_ROOT)/share/doc/kido/README.md
	install -m 0644 LICENSE $(DIST_ROOT)/share/doc/kido/LICENSE
	COPYFILE_DISABLE=1 tar -C $(DIST_ROOT) $(TAR_FLAGS) -czf $(DIST_TAR) bin libexec share
	rm -rf $(DIST_ROOT)
	install -m 0755 install.sh $(DISTDIR)/install.sh
	rm -f $(DISTDIR)/SHA256SUMS $(DISTDIR)/SHA256SUMS.sig
	cd $(DISTDIR) && $(SHA256) $(DIST_NAME).tar.gz install.sh $$(test -f kido-vk-worker-$(VERSION)-linux-arm64 && echo kido-vk-worker-$(VERSION)-linux-arm64) > SHA256SUMS
	@cat $(DISTDIR)/SHA256SUMS

sign-dist:
	@test -n "$(RELEASE_KEY)" || { echo "error: set RELEASE_KEY to the release signing key" >&2; exit 1; }
	@test -f $(DISTDIR)/SHA256SUMS || { echo "error: run make dist first" >&2; exit 1; }
	rm -f $(DISTDIR)/SHA256SUMS.sig
	ssh-keygen -Y sign -f $(RELEASE_KEY) -n $(RELEASE_NAMESPACE) $(DISTDIR)/SHA256SUMS
	@awk '{ print "kido namespaces=\"$(RELEASE_NAMESPACE)\" " $$1 " " $$2 }' $(RELEASE_PUB) > $(DISTDIR)/.allowed_signers
	ssh-keygen -Y verify -f $(DISTDIR)/.allowed_signers -I kido -n $(RELEASE_NAMESPACE) \
	  -s $(DISTDIR)/SHA256SUMS.sig < $(DISTDIR)/SHA256SUMS
	@rm -f $(DISTDIR)/.allowed_signers

install: $(SIGN_DEP)
	install -d $(BINDIR) $(LIBEXECDIR) $(DOCDIR)
	install -m 0755 $(OUT)/kido $(BINDIR)/kido
	@if [ -f $(OUT)/kido-agent ]; then echo "install -m 0755 $(OUT)/kido-agent $(LIBEXECDIR)/kido-agent"; \
	  install -m 0755 $(OUT)/kido-agent $(LIBEXECDIR)/kido-agent; \
	else echo "note: $(OUT)/kido-agent was not built; not installing it" >&2; fi
	@for a in kido-agent-linux kido-agent-linux-amd64; do \
	  if [ -f "$(OUT)/$$a" ]; then echo "install -m 0755 $(OUT)/$$a $(LIBEXECDIR)/$$a"; \
	    install -m 0755 "$(OUT)/$$a" "$(LIBEXECDIR)/$$a"; fi; \
	done
ifeq ($(HAVE_VMM),yes)
	install -m 0755 $(OUT)/kido-vmm $(LIBEXECDIR)/kido-vmm
endif
ifeq ($(TARGET_OS),darwin)
	install -m 0755 $(OUT)/kido-d $(BINDIR)/kido-d
	@for h in kido-vmm-hvf kido-metal-worker; do \
	  if [ -f "$(OUT)/$$h" ]; then echo "install -m 0755 $(OUT)/$$h $(LIBEXECDIR)/$$h"; \
	    install -m 0755 "$(OUT)/$$h" "$(LIBEXECDIR)/$$h"; fi; \
	done
endif
ifeq ($(TARGET_OS)-$(TARGET_ARCH),linux-arm64)
	install -m 0755 $(OUT)/kido-d $(BINDIR)/kido-d
	@for h in kido-wl-sink kido-vk-worker kido-probe; do \
	  if [ -f "$(OUT)/$$h" ]; then echo "install -m 0755 $(OUT)/$$h $(LIBEXECDIR)/$$h"; \
	    install -m 0755 "$(OUT)/$$h" "$(LIBEXECDIR)/$$h"; fi; \
	done
else ifeq ($(TARGET_OS)-$(TARGET_ARCH),linux-amd64)
	install -m 0755 $(OUT)/kido-d $(BINDIR)/kido-d
	@if [ -f "$(OUT)/kido-wl-sink" ]; then echo "install -m 0755 $(OUT)/kido-wl-sink $(LIBEXECDIR)/kido-wl-sink"; \
	  install -m 0755 "$(OUT)/kido-wl-sink" "$(LIBEXECDIR)/kido-wl-sink"; fi
endif
	install -m 0644 README.md $(DOCDIR)/README.md
	install -m 0644 LICENSE $(DOCDIR)/LICENSE

uninstall:
	rm -f $(BINDIR)/kido $(BINDIR)/kido-d $(LIBEXECDIR)/kido-agent $(LIBEXECDIR)/kido-agent-linux $(LIBEXECDIR)/kido-agent-linux-arm64 $(LIBEXECDIR)/kido-agent-linux-amd64 $(LIBEXECDIR)/kido-vmm $(LIBEXECDIR)/kido-wl-sink $(LIBEXECDIR)/kido-vmm-hvf $(LIBEXECDIR)/kido-metal-worker $(LIBEXECDIR)/kido-vk-worker $(LIBEXECDIR)/kido-probe $(DOCDIR)/README.md $(DOCDIR)/LICENSE
	-rmdir $(LIBEXECDIR) $(DOCDIR) 2>/dev/null

check-strip: $(SIGN_DEP)
	@bins=""; \
	for b in $(BUILD_TARGETS); do \
	  if [ -f "$$b" ]; then bins="$$bins $$b"; fi; \
	done; \
	bash scripts/check-release-strip.sh $$bins

ifeq ($(TARGET_OS),darwin)
test: test-vmm
	bash scripts/check-kmtl-proto.sh
	$(GO) test ./...
else
test:
	bash scripts/check-kmtl-proto.sh
	$(GO) test ./...
endif

vet:
	$(GO) vet ./...

clean:
	rm -rf $(OUT) $(DISTDIR)

help:
	@echo "make              build $(BUILD_TARGETS) for $(TARGET_OS)/$(TARGET_ARCH) (VERSION=$(VERSION))"
	@echo "make sign         sign $(OUT)/* on darwin (DEVELOPER_ID > SIGN_IDENTITY > ad-hoc)"
	@echo "make sign-status  show active macOS signing config and verify $(OUT)/* signatures"
	@echo "make dist         $(DIST_TAR), $(DISTDIR)/install.sh and $(DISTDIR)/SHA256SUMS"
	@echo "make sign-dist RELEASE_KEY=FILE   sign SHA256SUMS with ssh-keygen -Y sign"
	@echo "make install      install into PREFIX=$(PREFIX) (DESTDIR is honored); then run: kido import-oci alpine:3.21 && kido run --rm alpine:3.21 uname -a"
	@echo "make uninstall    remove what install put there"
	@echo "make test | vet   go test ./... | go vet ./..."
	@echo "make clean        remove $(OUT)/ and $(DISTDIR)/"
	@echo "TARGET_OS=linux TARGET_ARCH=arm64 cross-builds for Linux; OUT=DIR DISTDIR=DIR set output dirs"
	@echo "Untracked Makefile.local (if present) is included for local overrides such as SIGN_IDENTITY"

# notify.c, kmtl_shm.c, kmtl_trace.c, and nat_proxy.c tests, with the address and undefined-behaviour sanitizers.
test-vmm:
	@mkdir -p $(OUT)
	xcrun clang -O1 -g -Wall -Wextra -fsanitize=address,undefined -o $(OUT)/notify_test vmm/notify_test.c vmm/notify.c
	$(OUT)/notify_test
	xcrun clang -O1 -g -Wall -Wextra -fsanitize=address,undefined -o $(OUT)/kmtl_shm_test vmm/kmtl_shm_test.c vmm/kmtl_shm.c
	$(OUT)/kmtl_shm_test
	xcrun clang -O1 -g -Wall -Wextra -fsanitize=address,undefined -o $(OUT)/kmtl_hotplug_test vmm/kmtl_hotplug_test.c vmm/kmtl_hotplug.c
	$(OUT)/kmtl_hotplug_test
	xcrun clang -O1 -g -Wall -Wextra -fsanitize=address,undefined -o $(OUT)/kmtl_trace_test vmm/kmtl_trace_test.c vmm/kmtl_trace.c
	$(OUT)/kmtl_trace_test
	xcrun clang -O1 -g -Wall -Wextra -fsanitize=address,undefined -o $(OUT)/kmtl_gfx_table_test vmm/kmtl_gfx_table_test.c
	$(OUT)/kmtl_gfx_table_test
	xcrun clang -O1 -g -Wall -Wextra -fsanitize=address,undefined -o $(OUT)/kmtl_surface_test vmm/kmtl_surface_test.c vmm/kmtl_surface.c
	$(OUT)/kmtl_surface_test
	xcrun clang -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -o $(OUT)/kmtl_input_test vmm/kmtl_input_test.c vmm/kmtl_input.c
	$(OUT)/kmtl_input_test
	xcrun clang -O1 -g -Wall -Wextra -fsanitize=address,undefined -o $(OUT)/nat_proxy_test vmm/nat_proxy_test.c vmm/nat_proxy.c
	$(OUT)/nat_proxy_test
	xcrun clang -fobjc-arc -O1 -g -Wall -Wextra -Wno-unused-parameter -mmacosx-version-min=13.0 -fsanitize=address,undefined \
	  -framework AppKit -framework Foundation -framework GameController -framework Metal -framework QuartzCore -framework Virtualization \
	  -o $(OUT)/metal_checkpoint_test vmm/metal_checkpoint_test.m vmm/metal.m vmm/metal_checkpoint.m vmm/metal_graphics.m vmm/metal_display.m vmm/metal_iosurface.m vmm/metal_raytracing.m vmm/kmtl_surface.c vmm/kmtl_input.c vmm/kmtl_shm.c vmm/kmtl_hotplug.c vmm/kmtl_trace.c
	$(OUT)/metal_checkpoint_test
	xcrun clang -fobjc-arc -O1 -g -Wall -Wextra -Werror -Wno-unused-parameter -mmacosx-version-min=13.0 -fsanitize=address,undefined \
	  -framework AppKit -framework Foundation -framework GameController -framework Metal -framework QuartzCore -framework Virtualization \
	  -o $(OUT)/metal_iosurface_test vmm/metal_iosurface_test.m vmm/metal.m vmm/metal_checkpoint.m vmm/metal_graphics.m vmm/metal_display.m vmm/metal_iosurface.m vmm/metal_raytracing.m vmm/kmtl_surface.c vmm/kmtl_input.c vmm/kmtl_shm.c vmm/kmtl_hotplug.c vmm/kmtl_trace.c
	$(OUT)/metal_iosurface_test
	xcrun clang -fobjc-arc -O1 -g -Wall -Wextra -Werror -Wno-unused-parameter -mmacosx-version-min=13.0 -fsanitize=address,undefined \
	  -framework AppKit -framework Foundation -framework GameController -framework Metal -framework QuartzCore -framework Virtualization \
	  -o $(OUT)/metal_raytracing_test vmm/metal_raytracing_test.m vmm/metal.m vmm/metal_checkpoint.m vmm/metal_graphics.m vmm/metal_display.m vmm/metal_iosurface.m vmm/metal_raytracing.m vmm/kmtl_surface.c vmm/kmtl_input.c vmm/kmtl_shm.c vmm/kmtl_hotplug.c vmm/kmtl_trace.c
	$(OUT)/metal_raytracing_test
