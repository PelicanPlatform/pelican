#!/bin/sh
#
# Copyright (C) 2026, Pelican Project, Morgridge Institute for Research
#
# Licensed under the Apache License, Version 2.0 (the "License"); you
# may not use this file except in compliance with the License.  You may
# obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

# Print the RPM Release for the pelican-lotman package: the Pelican version
# the checkout is at, spelled so that RPM orders it the way Pelican's releases
# are ordered. See rpm/pelican-lotman.spec for why the Release carries it.
#
#   v26.1.0                ->  26.1.0
#   v26.1.0-rc.1           ->  26.1.0~rc.1        (sorts before 26.1.0)
#   v26.1.0-rc.1-5-gabc12  ->  26.1.0~rc.1^5.gabc12  (after the rc, before 26.1.0)
#   v26.1.0-5-gabc12       ->  26.1.0^5.gabc12    (after 26.1.0, before 26.1.1)
#
# RPM forbids '-' in a Release, and '~' and '^' are its spellings for "before"
# and "after". A checkout with no release tag in reach -- a shallow clone, for
# one -- prints 0, which sorts below every real release.
#
# Usage: pelican-lotman-release.sh

set -eu

# The docs-only tags (v26.0.4-docs.0) are not releases.
desc=$(git describe --tags --match 'v[0-9]*' --exclude '*-docs.*' 2> /dev/null || true)
if [ -z "${desc}" ]; then
    echo 0
    exit 0
fi
printf '%s\n' "${desc}" | sed -E -e 's/^v//' -e 's/-([0-9]+)-g([0-9a-f]+)$/^\1.g\2/' -e 's/-/~/g'
