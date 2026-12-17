#!/usr/bin/env bash
set -euo pipefail

prefix="${1:?Usage: bash scripts/build-pg17-fixture.sh ABSOLUTE_INSTALL_DIR}"
[[ "$prefix" == /* ]] || { echo 'Use an absolute install directory.' >&2; exit 2; }
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/p3-pg-source.XXXXXXXX")"
cd "$work"
curl --fail --silent --show-error --location --retry 2 --max-time 120 \
  --proto '=https' --proto-redir '=https' --output postgresql-17.12.tar.bz2 \
  https://ftp.postgresql.org/pub/source/v17.12/postgresql-17.12.tar.bz2
printf '%s  %s\n' 9cf136a703d8ee2f83465c43be4e9e8e7930c82b0bfba13be7e2537be769ac55 \
  postgresql-17.12.tar.bz2 | sha256sum -c -
tar -xjf postgresql-17.12.tar.bz2
cd postgresql-17.12
./configure --prefix="$prefix" --with-openssl --without-icu --without-readline --without-zlib > configure.log ||
  { tail -n 40 configure.log >&2; exit 1; }
make --silent -j2 -C src install
