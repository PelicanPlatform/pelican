# ***************************************************************
#
#  Copyright (C) 2026, Pelican Project, Morgridge Institute for Research
#
#  Licensed under the Apache License, Version 2.0 (the "License"); you
#  may not use this file except in compliance with the License.  You may
#  obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
#
# ***************************************************************

# Throughout the build, we need to refer to the platform that
# we're building *on* and the platform that we're building *for*.
# (Docker BuildKit and Go both support cross-compilation.)
#
# For quick reference, the relevant build args are commented-out
# below. They are present in the global scope by default, so they
# only need to be declared in the build stages that need them.
#
# More thorough documentation can be found at:
#
#   https://docs.docker.com/reference/dockerfile/#automatic-platform-args-in-the-global-scope
#
# ARG BUILDPLATFORM
# ARG BUILDOS
# ARG BUILDARCH
# ARG TARGETPLATFORM
# ARG TARGETOS
# ARG TARGETARCH

# For selecting OSG-maintained packages.
# BASE_OS must match the major version of the AlmaLinux base image
# in the FROM lines below (e.g., "el9" for almalinux:9.x).
ARG BASE_OS=el9
ARG OSG_SERIES=25
ARG OSG_REPO=osg-testing

# For compiling custom/one-off releases of Pelican.
# (We cannot supply a default value because GoReleaser will use it as-is.)
ARG GORELEASER_CURRENT_TAG

# For controlling the UID/GID of users in the container images.
# Note that XRootD's UID and GID here are effectively set in stone
# because of existing data in the wild that is owned by these IDs.
ARG PELICAN_USERNAME=pelican
ARG PELICAN_UID=10941
ARG PELICAN_GID=10941
ARG XROOTD_USERNAME=xrootd
ARG XROOTD_UID=10940
ARG XROOTD_GID=10940
ARG TOMCAT_USERNAME=tomcat
ARG TOMCAT_UID=10443
ARG TOMCAT_GID=10443

# For controlling how XRootD plugins are installed:
#
#   - Set '*_BUILD' to 'true' to build RPMs from source.
#     Otherwise, the RPMs will be installed from the "usual" repositories.
#
#   - Set '*_VER' to the version (tag) to install, without the leading "v".
#     When building RPMs from source, this may be any commit spec understood
#     by 'git checkout'.
#
#   - Optionally, set '*_RELEASE' to the specific RPM "release" (i.e. build)
#     when installing from repositories.  These options have no effect when
#     building from source.
#
#     WARNING: When building an RPM from source, the version the built RPM
#     claims to be will *always* come from the .spec file. The upstream Git
#     repository must have a correct .spec file, or confusion will ensue.
# Note: github_scripts/osx_install.sh also (separately) specifies the version to use.
# Until the two places are programmatically synchronized, please double-check by hand
# when doing version changes.
ARG XRDCL_PELICAN_SRC_BUILD=false
ARG XRDCL_PELICAN_VER=1.8.4
ARG XRDCL_PELICAN_RELEASE=
# ARG XRDCL_PELICAN_RELEASE="1.osg${OSG_SERIES}.${BASE_OS}"
ARG XROOTD_LOTMAN_SRC_BUILD=false
ARG XROOTD_LOTMAN_VER=0.1.0
ARG XROOTD_LOTMAN_RELEASE=
# ARG XROOTD_LOTMAN_RELEASE="1.1.osg${OSG_SERIES}.${BASE_OS}"
ARG XROOTD_S3_HTTP_SRC_BUILD=false
ARG XROOTD_S3_HTTP_VER=0.6.10
ARG XROOTD_S3_HTTP_RELEASE=
# ARG XROOTD_S3_HTTP_RELEASE=".osg${OSG_SERIES}.${BASE_OS}"
ARG XRDHTTP_PELICAN_SRC_BUILD=false
ARG XRDHTTP_PELICAN_VER=0.0.13
ARG XRDHTTP_PELICAN_RELEASE=
# ARG XRDHTTP_PELICAN_RELEASE="1.osg${OSG_SERIES}.${BASE_OS}"
ARG XROOTD_MULTIUSER_SRC_BUILD=false
ARG XROOTD_MULTIUSER_VER=2.2.1
ARG XROOTD_MULTIUSER_RELEASE=
# ARG XROOTD_MULTIUSER_RELEASE="1.1.osg${OSG_SERIES}.${BASE_OS}"

#################################################################
# GoReleaser
#
# These stages exist only to supply the GoReleaser binary to later
# stages. There are two because pelican-build-base runs on the
# build platform, while pelican-dev targets the target platform.
#
# Keep the two FROM lines on the same version.
# The GitHub Actions workflows read the version from these lines
# (see .github/scripts/goreleaser/goreleaser_version.sh).
#################################################################
FROM --platform=${BUILDPLATFORM} goreleaser/goreleaser:v2.20.5@sha256:f7b88afd5a1bcb05c66068df2dd64b08a217587798d5d213d0bbc19029024b80 AS goreleaser-build
FROM goreleaser/goreleaser:v2.20.5@sha256:f7b88afd5a1bcb05c66068df2dd64b08a217587798d5d213d0bbc19029024b80 AS goreleaser-target

#################################################################
# Pelican Build Base
#
# This stage sets up the infrastructure for building the Pelican
# binaries. The actual build happens in a later stage because it
# depends on the target we're building for.
#################################################################
FROM --platform=${BUILDPLATFORM} almalinux:9.9@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047 AS pelican-build-base
ARG BUILDPLATFORM
ARG BUILDOS
ARG BUILDARCH

# Install GoReleaser.
COPY --from=goreleaser-build /usr/bin/goreleaser /usr/local/bin/goreleaser

WORKDIR /pelican-build

# Use a dnf cache distinct from the one used by the other stages.
# When the build and target platforms are the same, sharing a cache
# makes this stage wait on theirs, and vice versa.
#
# This stage should not block others, because it can be the rate-limiting
# step when building all of the "final" images.

RUN --mount=type=bind,source=go.mod,target=/context/go.mod \
    --mount=type=bind,source=web_ui/frontend/package.json,target=/context/package.json \
    --mount=type=cache,id=dnf-pelican-build-${BUILDPLATFORM},target=/var/cache/dnf,sharing=locked \
    <<ENDRUN

  set -eux
  set -o pipefail

  dnf install -y git jq make

  # Install Go.
  # Use go.mod and the go.dev API to determine the most recent version.
  # References:
  #   - https://pkg.go.dev/golang.org/x/website/internal/dl
  #   - https://github.com/golang/go/issues/34864

  GO_LANG_VER=$(grep -E '^go[[:space:]]*[0-9]+\.[0-9]+' /context/go.mod | grep -oE '[0-9]+\.[0-9]+')
  GO_TOOLCHAIN_VER=$(curl https://go.dev/dl/?mode=json | jq -r ".[].version | select(startswith(\"go${GO_LANG_VER}\"))" | sort -rV | head -n 1)
  rm -rf /usr/local/go
  curl -fSL https://dl.google.com/go/${GO_TOOLCHAIN_VER}.${BUILDOS}-${BUILDARCH}.tar.gz | tar -xz -f - -C /usr/local

  # Install Node.js.
  #
  # We use npm to bootstrap the installation of the required Node.js version
  # and an updated version of npm itself. The `dnf remove` in the middle is to
  # avoid there being multiple, incompatible versions of npm.
  #
  # libatomic is a runtime dependency of the Node.js >= 24 binaries; the
  # minimal AlmaLinux base image does not include it, so install it explicitly.

  dnf install -y libatomic npm
  npm install -g n
  n $(jq < /context/package.json -r .engines.node)
  dnf remove -y npm
  npm install -g npm@latest
  n prune

  # The web UI is built with pnpm. Install the exact version pinned by the
  # "packageManager" field so this image, CI, and the lockfile all agree.
  # Corepack used to provide this shim but is no longer bundled with current
  # Node releases, so install it through npm instead.

  npm install -g "$(jq < /context/package.json -r .packageManager)"
ENDRUN

# Make sure that the version of Go we just installed comes first.
ENV PATH="/usr/local/go/bin:${PATH}"

#################################################################
# Pelican Build
#
# This stage builds the Pelican binaries. Later stages should
# COPY them out as needed.
#################################################################
FROM --platform=${BUILDPLATFORM} pelican-build-base AS pelican-build
ARG TARGETPLATFORM
ARG TARGETOS
ARG TARGETARCH
ARG GORELEASER_CURRENT_TAG
ARG IS_NONRELEASE_BUILD=true

ENV GORELEASER_CURRENT_TAG=${GORELEASER_CURRENT_TAG}
ENV GOOS=${TARGETOS}
ENV GOARCH=${TARGETARCH}

COPY . .

RUN --mount=type=cache,id=go-cache,target=/root/.cache/go-build,sharing=shared \
    --mount=type=cache,id=go-mod-cache-${TARGETPLATFORM},target=/root/go,sharing=locked \
    --mount=type=cache,id=pnpm-store-${TARGETPLATFORM},target=/root/.local/share/pnpm/store,sharing=locked \
    --mount=type=cache,id=node-modules-${TARGETPLATFORM},target=/pelican-build/web_ui/frontend/node_modules,sharing=locked \
    --mount=type=cache,id=nextjs-cache-${TARGETPLATFORM},target=/pelican-build/web_ui/frontend/.next/cache,sharing=locked \
    <<ENDRUN

  set -eux
  set -o pipefail

  make goreleaser-config

  if ${IS_NONRELEASE_BUILD}; then
    goreleaser build --id pelican --id pelican-server --clean --single-target --snapshot --config .goreleaser.generated.yml
  else
    goreleaser build --id pelican --id pelican-server --clean --single-target --config .goreleaser.generated.yml
  fi

  # NOTE (brianaydemir): GoReleaser creates a dist directory whose path
  # includes the target architecture variant. Unfortunately, Docker does
  # not seem to reliably set TARGETVARIANT.
  #
  # On the assumption that we will never build for multiple variants of
  # one architecture, we create a symlink to make it easier for later build
  # stages to COPY files out.

  if [ "$TARGETARCH" = "amd64" ]; then
    VARIANT="v1"
  elif [ "$TARGETARCH" = "arm64" ]; then
    VARIANT="v8.0"
  fi
  for dir in ${PWD}/dist/*${TARGETOS}_${TARGETARCH}*; do
    ln -s ${dir} ${dir%_${VARIANT}}
  done
ENDRUN

#################################################################
# LotMan Build
#
# Builds libLotMan -- the C ABI over Pelican's native Go lot engine
# (lotman/cshared) -- and packages it as an RPM that replaces the C++
# `lotman` package.
#
# The XRootD purge plugin runs in a separate process from pelican-server and
# reaches lots through this shared library. The C++ implementation keeps its
# lots in a different file, under a different schema, than the Go engine the
# cache now writes through, so installing that one instead would point the
# plugin at an empty database and it would purge nothing by lot. The two have
# to be the same implementation, and this is it.
#
# Unlike the Pelican binaries, the library needs cgo, which rules out
# cross-compiling from the build platform; this stage runs on the TARGET
# platform with a native toolchain.
#################################################################
FROM almalinux:9.9@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047 AS lotman-build
ARG TARGETPLATFORM
ARG TARGETARCH
# The package's Release: the Pelican version, as rpm/pelican-lotman-release.sh
# prints it. The packages Pelican publishes are built with it set (see
# .github/workflows/build-lotman-rpm.yml); the copy installed into the images
# is never upgraded in place, so it keeps the spec's placeholder.
ARG LOTMAN_RELEASE=0

COPY . /pelican-src
WORKDIR /pelican-src

RUN --mount=type=cache,id=dnf-${TARGETPLATFORM},target=/var/cache/dnf,sharing=locked \
    --mount=type=cache,id=go-cache-lotman-${TARGETPLATFORM},target=/root/.cache/go-build,sharing=shared \
    --mount=type=cache,id=go-mod-cache-${TARGETPLATFORM},target=/root/go,sharing=locked \
    <<ENDRUN

  set -eux
  set -o pipefail

  # gcc-c++ is for the spec's %check, which compiles the published header
  # the way xrootd-lotman does.
  dnf install -y gcc gcc-c++ jq rpm-build

  # Install Go the same way pelican-build-base does, from go.mod's version.
  # That version is newer than the `golang` any EL9 repository carries, which
  # is also why rpmbuild runs with --nodeps below: the spec's BuildRequires
  # describe what a distribution builder needs, and this stage satisfies them
  # out of band.

  GO_LANG_VER=$(grep -E '^go[[:space:]]*[0-9]+\.[0-9]+' go.mod | grep -oE '[0-9]+\.[0-9]+')
  GO_TOOLCHAIN_VER=$(curl https://go.dev/dl/?mode=json | jq -r ".[].version | select(startswith(\"go${GO_LANG_VER}\"))" | sort -rV | head -n 1)
  rm -rf /usr/local/go
  curl -fSL https://dl.google.com/go/${GO_TOOLCHAIN_VER}.linux-${TARGETARCH}.tar.gz | tar -xz -f - -C /usr/local
  export PATH="/usr/local/go/bin:${PATH}"

  rpmbuild -bb --nodeps --build-in-place --define '_topdir /lotman-build' \
    --define "lotman_release ${LOTMAN_RELEASE}" rpm/pelican-lotman.spec
ENDRUN

#################################################################
# LotMan RPM
#
# An export-only stage holding just the packages the stage above
# built, so CI can pull them out without dragging along the Go
# toolchain and the source tree:
#
#   docker build --target lotman-rpm -f images/Dockerfile \
#     --output type=local,dest=dist/lotman-rpm .
#
# Sharing one definition with the image build is the point: the
# RPM CI publishes is produced by the same rpmbuild invocation
# that the cache image installs, so the spec's %check runs in
# both and neither can drift.
#################################################################
FROM scratch AS lotman-rpm
COPY --from=lotman-build /lotman-build/RPMS /

#################################################################
# Pelican Software Base
#
# This stage should contain setup common to all images that we wish
# to build (director, registry, origin, cache, etc.).
#################################################################
FROM almalinux:9.9@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047 AS pelican-software-base
ARG TARGETPLATFORM
ARG BASE_OS
ARG OSG_SERIES
ARG PELICAN_USERNAME
ARG PELICAN_UID
ARG PELICAN_GID

WORKDIR /pelican
RUN --mount=type=bind,source=images/pelican.yaml,target=/context/pelican.yaml \
    --mount=type=cache,id=dnf-${TARGETPLATFORM},target=/var/cache/dnf,sharing=locked \
    <<ENDRUN

  set -eux
  set -o pipefail

  # Create a user and group for running Pelican daemons.

  groupadd -g ${PELICAN_GID} ${PELICAN_USERNAME}
  useradd -u ${PELICAN_UID} -g ${PELICAN_GID} -d / -s /sbin/nologin -c "Pelican daemons" ${PELICAN_USERNAME}

  # Create directories for Pelican's configuration files.

  mkdir -p /usr/share/pelican/config.d
  mkdir -p /etc/pelican/config.d
  cp /context/pelican.yaml /etc/pelican/pelican.yaml

  # Throughout this build, we will have Docker's build process cache dnf's
  # cache directory, so that we can not include it in any final images and
  # also not incur the penalty of constantly re-pulling repo metadata.
  #
  # We configure dnf to expire metadata after 30min so that any build that
  # is triggered uses relatively up-to-date metadata.

  printf '%s\n' "metadata_expire=1800" >> /etc/dnf/dnf.conf

  # Apply security updates released since the pinned base image was built.

  dnf upgrade -y --security

  # Install OSG's yum repositories (https://osg-htc.org/docs/common/yum/).

  dnf install -y \
    epel-release \
    yum-utils \
    https://repo.osg-htc.org/osg/${OSG_SERIES}-main/osg-${OSG_SERIES}-main-${BASE_OS}-release-latest.rpm
  crb enable
  yum-config-manager --setopt=install_weak_deps=False --save

  # Install common software.

  # NOTE: libatomic is a runtime dependency of the Node.js >= 24 binaries.
  # It is needed both by the Node.js that later stages install via `n` and by
  # the Node.js that `actions/setup-node` downloads when CI jobs run inside
  # images derived from this base. Installing it here covers every descendant
  # image (test, dev, origin, cache, central services).
  dnf install -y \
    'dnf-command(versionlock)' \
    jq \
    less \
    libatomic \
    osg-ca-certs \
    procps \
    psmisc \
    python3-pip \
    sqlite \
    tini \
    unzip
ENDRUN

#################################################################
# XRootD Software Init
#
# This stage adds the core of the XRootD installation, i.e.,
# everything that should be installed from an existing RPM.
#################################################################
FROM pelican-software-base AS xrootd-software-init
ARG TARGETPLATFORM
ARG TARGETARCH
ARG BASE_OS
ARG OSG_SERIES
ARG OSG_REPO
ARG XROOTD_USERNAME
ARG XROOTD_UID
ARG XROOTD_GID

# Pin the version of XRootD to ensure consistency across all installations.
# We install from the selected OSG repo and pin the version.
# NOTE: If you update this version, you must also update the version in
# github_scripts/osx_install.sh.
ARG XROOTD_VER="5.9.8"
ARG XROOTD_RELEASE="1.3.osg${OSG_SERIES}.${BASE_OS}"

# The packages need to be installed in a single dnf command in
# order to avoid unresolvable dependencies.
RUN --mount=type=cache,id=dnf-${TARGETPLATFORM},target=/var/cache/dnf,sharing=locked <<ENDRUN
  set -eux
  set -o pipefail

  # Create a user and group for running XRootD daemons.

  groupadd -g ${XROOTD_GID} ${XROOTD_USERNAME}
  useradd -u ${XROOTD_UID} -g ${XROOTD_GID} -d / -s /sbin/nologin -c "XRootD daemons" ${XROOTD_USERNAME}

  # NOTE: The `devel` packages are not necessary for any production
  # container images, but including them here means we that don't need to
  # duplicate all this logic when building other stages and images.

  PACKAGES="\
    xrootd \
    xrootd-libs \
    xrootd-client \
    xrootd-client-libs \
    xrootd-server \
    xrootd-server-libs \
    xrootd-scitokens \
    xrootd-selinux \
    xrootd-voms \
    xrdcl-http \
    \
    xrootd-devel \
    xrootd-client-devel \
    xrootd-private-devel \
    xrootd-server-devel \
    "

  # Build pinned package names (NVR format) from XRootD version and release.
  package_names=()

  for package in ${PACKAGES}; do
    package_names+=(${package}-${XROOTD_VER}-${XROOTD_RELEASE})
  done

  # Install the pinned packages
  dnf install -y --enablerepo=${OSG_REPO} "${package_names[@]}"

  # Pelican is sensitive to the exact XRootD version that is
  # installed, so having just installed a specific set of packages,
  # prevent other packages from changing them via dependencies.

  dnf versionlock "xrootd*"

  # Install PKCS#11 dependencies required by XRootD when Server.EnablePKCS11 is
  # enabled. These packages provide the OpenSSL 3.x provider and the p11-kit
  # Unix-socket server that Pelican's p11proxy communicates with.

  dnf install -y p11-kit-server pkcs11-provider
ENDRUN

#################################################################
# XRootD Build
#
# This stage builds XRootD components from source.
#################################################################
FROM xrootd-software-init AS xrootd-build
ARG XRDCL_PELICAN_SRC_BUILD
ARG XRDCL_PELICAN_VER
ARG XRDHTTP_PELICAN_SRC_BUILD
ARG XRDHTTP_PELICAN_VER
ARG XROOTD_LOTMAN_SRC_BUILD
ARG XROOTD_LOTMAN_VER
ARG XROOTD_S3_HTTP_SRC_BUILD
ARG XROOTD_S3_HTTP_VER
ARG XROOTD_MULTIUSER_SRC_BUILD
ARG XROOTD_MULTIUSER_VER
ARG OSG_REPO

WORKDIR /xrootd-build

RUN --mount=type=bind,from=lotman-build,source=/lotman-build,target=/lotman-build \
    --mount=type=cache,id=dnf-${TARGETPLATFORM},target=/var/cache/dnf,sharing=locked \
    <<ENDRUN
  set -eux
  set -o pipefail

  # libLotMan comes from Pelican's own Go engine (see the LotMan Build stage),
  # not from the C++ `lotman` package. Install it first: xrootd-lotman carries
  # `BuildRequires: lotman >= 0.1.0`, which this package's versioned
  # `Provides: lotman` satisfies, so a source build of the plugin compiles
  # against this header and links against this library.

  dnf install -y /lotman-build/RPMS/*/pelican-lotman-*.rpm

  # Install the build requirements only if we actually need them, so that we
  # don't slow down the overall build unnecessarily.

  have_requirements=false

  install_requirements() {
    if ! ${have_requirements}; then
      # nlohmann-json-devel and json-schema-validator-devel come from the
      # OSG repos.
      dnf install -y --enablerepo=${OSG_REPO} \
            cmake3 \
            gcc-c++ \
            git \
            rpmdevtools \
            systemd \
            \
            curl-devel \
            libcap-devel \
            libuuid-devel \
            openssl-devel \
            sqlite-devel \
            tinyxml2-devel \
            zlib-devel \
            \
            json-schema-validator-devel \
            nlohmann-json-devel
    fi
    have_requirements=true
  }

  # The implementation and use of `run_task` is made possible by bash's
  # "indirect expansion" feature, and an assumption that all of the relevant
  # GitHub repositories are laid out similarly.
  #
  # References:
  #   - https://www.gnu.org/software/bash/manual/html_node/Shell-Parameter-Expansion.html
  #   - https://unix.stackexchange.com/a/718622

  run_task() {
    local ARG=$1
    local PROJECT=$2
    local REPO=$3

    local SRC_BUILD=${ARG}_SRC_BUILD
    local VER=${ARG}_VER

    if ${!SRC_BUILD}; then
      install_requirements
      git clone https://github.com/${PROJECT}/${REPO}.git ${REPO}
      (
        # Use a subshell to scope the `cd` below to this `run_task` invocation.
        cd ${REPO}
        if [[ ${!VER} =~ "." ]]; then
          git checkout v${!VER}
        else
          git checkout ${!VER}
        fi
        rpmbuild -bb --build-in-place --define '_topdir /xrootd-build' rpm/${REPO}.spec
      )
      # Install the package in case its a dependency of a later package.
      dnf install -y /xrootd-build/RPMS/*/${REPO}-*.rpm
    fi
  }

  run_task  XRDCL_PELICAN     PelicanPlatform  xrdcl-pelican
  run_task  XRDHTTP_PELICAN   PelicanPlatform  xrdhttp-pelican
  run_task  XROOTD_LOTMAN     PelicanPlatform  xrootd-lotman
  run_task  XROOTD_S3_HTTP    PelicanPlatform  xrootd-s3-http
  run_task  XROOTD_MULTIUSER  opensciencegrid  xrootd-multiuser
ENDRUN

#################################################################
# XRootD Software Base
#
# This stage assembles together a complete XRootD installation
# for Pelican. In the name of simplicity, it includes both plugins
# for running an origin and plugins for running a cache.
#################################################################
FROM xrootd-software-init AS xrootd-software-base
ARG TARGETARCH
ARG XRDCL_PELICAN_SRC_BUILD
ARG XRDCL_PELICAN_VER
ARG XRDCL_PELICAN_RELEASE
ARG XRDHTTP_PELICAN_SRC_BUILD
ARG XRDHTTP_PELICAN_VER
ARG XRDHTTP_PELICAN_RELEASE
ARG XROOTD_LOTMAN_SRC_BUILD
ARG XROOTD_LOTMAN_VER
ARG XROOTD_LOTMAN_RELEASE
ARG XROOTD_S3_HTTP_SRC_BUILD
ARG XROOTD_S3_HTTP_VER
ARG XROOTD_S3_HTTP_RELEASE
ARG XROOTD_MULTIUSER_SRC_BUILD
ARG XROOTD_MULTIUSER_VER
ARG XROOTD_MULTIUSER_RELEASE
ARG OSG_REPO

RUN --mount=type=bind,from=xrootd-build,source=/xrootd-build,target=/xrootd-build \
    --mount=type=bind,from=lotman-build,source=/lotman-build,target=/lotman-build \
    --mount=type=cache,id=dnf-${TARGETPLATFORM},target=/var/cache/dnf,sharing=locked \
    <<ENDRUN

  set -eux
  set -o pipefail

  # Pelican's libLotMan, in place of the C++ `lotman` package. It must go in
  # before xrootd-lotman: the plugin's `Requires: lotman >= 0.1.0` is met by
  # this package's versioned Provides, so dnf does not pull the C++ one, and
  # its `Obsoletes: lotman` removes that package if something else drags it in.

  dnf install -y /lotman-build/RPMS/*/pelican-lotman-*.rpm

  # NOTE: We include the `PROJECT` parameter here, even thought it is not
  # used, in order to maintain symmetry with the xrootd-build stage above.

  run_task() {
    local ARG=$1
    local PROJECT=$2
    local REPO=$3

    local SRC_BUILD=${ARG}_SRC_BUILD
    local VER=${ARG}_VER
    local RELEASE=${ARG}_RELEASE

    if ${!SRC_BUILD}; then
      dnf install -y /xrootd-build/RPMS/*/${REPO}-*.rpm
    elif [ -n "${!RELEASE-}" ]; then
      dnf install -y --enablerepo=epel-testing --enablerepo=${OSG_REPO} ${REPO}-${!VER}-${!RELEASE}
    else
      # Non-release builds always install from osg-development -
      # these are the "hot-off-the-press" builds of software.
      # We _also_ need to enable osg-testing, because osg-development
      # only has the latest version of each package (and we may have an
      # older one pinned).
      dnf install -y --enablerepo=epel-testing --enablerepo=osg-development --enablerepo=osg-testing ${REPO}-${!VER}
    fi
  }

  run_task  XRDCL_PELICAN    PelicanPlatform  xrdcl-pelican
  run_task  XRDHTTP_PELICAN  PelicanPlatform  xrdhttp-pelican
  run_task  XROOTD_LOTMAN    PelicanPlatform  xrootd-lotman
  run_task  XROOTD_S3_HTTP   PelicanPlatform  xrootd-s3-http
  run_task  XROOTD_MULTIUSER opensciencegrid  xrootd-multiuser

  # Configure XRootD to use the Pelican plugin.
  rm -f /etc/xrootd/client.plugins.d/xrdcl-http-plugin.conf
ENDRUN

#################################################################
# Origin Software Base
#
# This stage assembles together everything needed to run a Pelican
# origin, except for the `pelican` binary itself.
#################################################################
FROM xrootd-software-base AS origin-software-base
ARG TARGETPLATFORM

RUN --mount=type=cache,id=dnf-${TARGETPLATFORM},target=/var/cache/dnf,sharing=locked \
    <<ENDRUN

  set -eux
  set -o pipefail

  # Some XRootD multi-user setups require sssd-client.
  dnf install -y sssd-client
ENDRUN

#################################################################
# Pelican Client
#################################################################
FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS client

ARG TARGETOS TARGETARCH
COPY --from=pelican-build /pelican-build/dist/pelican_${TARGETOS}_${TARGETARCH}/pelican /bin/pelican
RUN ["/usr/sbin/adduser", "-D", "-u", "1000", "pelican"]
USER pelican
ENTRYPOINT ["/bin/pelican"]

#################################################################
# Pelican Director and Registry (a.k.a. the Central Services)
#################################################################
FROM pelican-software-base AS central-services-base
ARG TARGETOS TARGETARCH
COPY --from=pelican-build /pelican-build/dist/pelican-server_${TARGETOS}_${TARGETARCH}/pelican-server /usr/local/sbin/pelican-server
COPY --from=pelican-build /pelican-build/dist/pelican_${TARGETOS}_${TARGETARCH}/pelican /usr/local/bin/pelican
COPY images/entrypoint.sh /entrypoint.sh

FROM central-services-base AS director
RUN python3 -m pip install --no-cache-dir geoip2
COPY scripts/geoquery.py /usr/local/sbin/geoquery
ENTRYPOINT ["/entrypoint.sh", "pelican-server", "director"]
CMD ["serve"]

FROM director AS osdf-director
RUN ln -s pelican-server /usr/local/sbin/osdf-server && \
    ln -s pelican /usr/local/bin/osdf
ENTRYPOINT ["/entrypoint.sh", "osdf-server", "director"]
CMD ["serve"]

FROM central-services-base AS registry
ENTRYPOINT ["/entrypoint.sh", "pelican-server", "registry"]
CMD ["serve"]

FROM registry AS osdf-registry
RUN ln -s pelican-server /usr/local/sbin/osdf-server && \
    ln -s pelican /usr/local/bin/osdf
ENTRYPOINT ["/entrypoint.sh", "osdf-server", "registry"]
CMD ["serve"]

#################################################################
# Pelican Origin
#################################################################
FROM origin-software-base AS origin
ARG TARGETOS TARGETARCH
COPY --from=pelican-build /pelican-build/dist/pelican-server_${TARGETOS}_${TARGETARCH}/pelican-server /usr/local/sbin/pelican-server
COPY --from=pelican-build /pelican-build/dist/pelican_${TARGETOS}_${TARGETARCH}/pelican /usr/local/bin/pelican
COPY images/entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh", "pelican-server", "origin"]
CMD ["serve"]

FROM origin AS osdf-origin
RUN ln -s pelican-server /usr/local/sbin/osdf-server && \
    ln -s pelican /usr/local/bin/osdf
ENTRYPOINT ["/entrypoint.sh", "osdf-server", "origin"]
CMD ["serve"]

#################################################################
# Pelican Cache
#################################################################
FROM xrootd-software-base AS cache
ARG TARGETOS TARGETARCH
COPY --from=pelican-build /pelican-build/dist/pelican-server_${TARGETOS}_${TARGETARCH}/pelican-server /usr/local/sbin/pelican-server
COPY --from=pelican-build /pelican-build/dist/pelican_${TARGETOS}_${TARGETARCH}/pelican /usr/local/bin/pelican
COPY images/entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh", "pelican-server", "cache"]
CMD ["serve"]

FROM cache AS osdf-cache
RUN ln -s pelican-server /usr/local/sbin/osdf-server && \
    ln -s pelican /usr/local/bin/osdf
ENTRYPOINT ["/entrypoint.sh", "osdf-server", "cache"]
CMD ["serve"]

#################################################################
# Testing Environment
#
# This container is for use in GitHub Actions workflows and should
# contain all of Pelican's runtime dependencies. It also contains
# additional packages that are needed for various test cases and that
# can reasonably be baked into the container.
#################################################################
FROM origin-software-base AS pelican-test
ARG TARGETPLATFORM
ARG TARGETOS
ARG TARGETARCH

RUN --mount=type=cache,id=dnf-${TARGETPLATFORM},target=/var/cache/dnf,sharing=locked <<ENDRUN
  set -eux
  set -o pipefail

  # Install packages for building and testing Pelican.
  # Go's race detector (-race) requires gcc.
  # GitHub Actions's caching infrastructure uses zstd.
  dnf install -y gcc git make zstd

  # Install HTCondor for integration tests, but forcibly remove any
  # Pelican packages it pulls in so that there is zero chance tests are
  # run using the wrong binary.
  #
  # Checked per package rather than removed blind: condor no longer
  # depends on these, so `rpm -e` on the whole list aborts the build
  # under `set -e` with "package pelican is not installed". Removal
  # itself is still allowed to fail loudly.
  dnf install -y --enablerepo=${OSG_REPO} condor
  for pkg in pelican pelican-osdf-compat; do
    if rpm -q "${pkg}" >/dev/null 2>&1; then
      rpm -e --nodeps "${pkg}"
    fi
  done

  # Add some normal user accounts for testing.
  # The inspiration for their names: https://en.wikipedia.org/wiki/Alice_and_Bob#Cast_of_characters.
  for name in alice bob carol dave; do
    useradd -m -s /bin/bash -c "Someone who would like to test Pelican" ${name}
  done

  # A shared group for testing secondary-group access.
  # alice is a member; bob is intentionally not.
  groupadd pelican_shared
  usermod -aG pelican_shared alice
ENDRUN

#################################################################
# Development Environment
#
# This container should contain all of Pelican's dependencies,
# both run-time and development-time. Because it is intended for
# development, it does not need Pelican itself.
#################################################################
FROM pelican-test AS pelican-dev
ARG TARGETPLATFORM
ARG TARGETOS
ARG TARGETARCH

# Install GoReleaser.
COPY --from=goreleaser-target /usr/bin/goreleaser /usr/local/bin/goreleaser

RUN --mount=type=bind,source=go.mod,target=/context/go.mod \
    --mount=type=bind,source=web_ui/frontend/package.json,target=/context/package.json \
    --mount=type=cache,id=dnf-${TARGETPLATFORM},target=/var/cache/dnf,sharing=locked \
    <<ENDRUN

  set -eux
  set -o pipefail

  dnf install -y git jq make

  # Install Go.
  # Use go.mod and the go.dev API to determine the most recent version.
  # References:
  #   - https://pkg.go.dev/golang.org/x/website/internal/dl
  #   - https://github.com/golang/go/issues/34864

  GO_LANG_VER=$(grep -E '^go[[:space:]]*[0-9]+\.[0-9]+' /context/go.mod | grep -oE '[0-9]+\.[0-9]+')
  GO_TOOLCHAIN_VER=$(curl https://go.dev/dl/?mode=json | jq -r ".[].version | select(startswith(\"go${GO_LANG_VER}\"))" | sort -rV | head -n 1)
  rm -rf /usr/local/go
  curl -fSL https://dl.google.com/go/${GO_TOOLCHAIN_VER}.${TARGETOS}-${TARGETARCH}.tar.gz | tar -xz -f - -C /usr/local

  # Install Node.js.
  #
  # We use npm to bootstrap the installation of the required Node.js version
  # and an updated version of npm itself. The `dnf remove` in the middle is to
  # avoid there being multiple, incompatible versions of npm.
  # (libatomic, a runtime dependency of Node.js >= 24, is inherited from
  # pelican-software-base.)

  dnf install -y npm
  npm install -g n
  n $(jq < /context/package.json -r .engines.node)
  dnf remove -y npm
  npm install -g npm@latest
  n prune

  # The web UI is built with pnpm. Install the exact version pinned by the
  # "packageManager" field so this image, CI, and the lockfile all agree.
  # Corepack used to provide this shim but is no longer bundled with current
  # Node releases, so install it through npm instead.

  npm install -g "$(jq < /context/package.json -r .packageManager)"

  # Install gotestsum for better test output formatting.
  # Make a copy of the binary so that non-root users can use it.

  /usr/local/go/bin/go install gotest.tools/gotestsum@latest
  cp ~/go/bin/gotestsum /usr/local/bin/gotestsum

  # Install a kitchen sink's worth of development tools and libraries.
  # nlohmann-json-devel and json-schema-validator-devel come from the
  # OSG repos.

  dnf install -y --enablerepo=${OSG_REPO} \
        cmake3 \
        delve \
        docker \
        gdb \
        gcc-c++ \
        graphviz \
        nano \
        python3.13 \
        python3.13-pip \
        systemd \
        valgrind \
        vim \
        \
        curl-devel \
        gtest-devel \
        libcap-devel \
        libuuid-devel \
        openssl-devel \
        python3.13-devel \
        sqlite-devel \
        tinyxml2-devel \
        zlib-devel \
        \
        json-schema-validator-devel \
        nlohmann-json-devel
ENDRUN

# Make sure that the version of Go we just installed comes first.
ENV PATH="/usr/local/go/bin:${PATH}"

# Suppress Git's "dubious ownership" warning.
ENV GOFLAGS="-buildvcs=false"

RUN python3.13 -m pip --no-cache-dir install pre-commit
COPY images/dev-config.yaml /etc/pelican/pelican.yaml
WORKDIR /app
COPY ./images/dev-container-entrypoint.sh /dev-container-entrypoint.sh
ENTRYPOINT ["/dev-container-entrypoint.sh"]
