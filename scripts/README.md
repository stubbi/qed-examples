# Registry qualification

The manual **Qualify public registry consumption** workflow starts on a fresh
Linux amd64 hosted runner. It takes exact public admission coordinates:
the toolchain, package manifest and Lake transport SHA-256 digests, the
admitted verification UUID, and the independently pinned raw Ed25519 public
key (64 lowercase hex digits). It never selects a latest build, uses a
credential, or submits a proof to QED.

The qualification independently checks the sealed ordinary passing QED
attestation, the exact log suffix ending at its covering signed head, the
sealed package and transport digests, and the exact build image and toolchain
profile. It checks both counted fresh kernels and all five advisory export
readers, including the complete export digest, the recorded terminal Job and
Pod readbacks, and the two import observers' signed view roster. It binds
the independent archive readback to the sealed coverage, checks the toolchain
descriptor and its installed executable and import-part bytes, and checks each
archive's SHA-256. It checks all pinned source
files against the package manifest.

It then measures two clean client workspaces with separate private Lake caches:

- Cold: Lake builds every dependency module and the client theorem locally.
- Lazy: unmodified Lake 4.33.1 downloads the exact revision map from the
  dependency's root with a custom cache service, then builds from the client
  root. A temporary loopback relay retrieves only the signed package's real
  revision and artifact URLs from qedsquare.com. It checks each exact byte
  count and SHA-256 before handing bytes to Lake. The relay does not prefetch
  archives, unpack them, or replace Lake's build logic.

The lazy measurement fails unless Lake fetches exactly the three dependency
archives, restores all three exact manifest `.olean`, `.ilean` and `.c` files, and compiles
only the downstream module. The report separates evidence and setup time
from mapping and build time. It also measures a warm local repeat, which
must compile and download nothing. These are client build timings, not independent
QED proof verification times.

Run only after the chosen artifacts are admitted and the public delivery
route is active. The workflow has no scheduled trigger. Its single successful
report is an Actions artifact and is also printed in the job log.

Test without the live service:

```sh
python3 -m unittest discover -s scripts -v
# Also exercise stock Lake against an offline fixture:
QED_NATIVE_LEAN_ROOT=/absolute/path/to/lean-4.33.1 python3 -m unittest discover -s scripts -v
```

The offline fixture builds the exact sample locally, uses its own temporary
mapping and archives, and checks the client and stock Lake protocol against
them. It supplies no production verification evidence.

## Transitive package qualification

The manual **Qualify transitive public registry consumption** workflow selects
three independently admitted packages (Base, Alt and Mid) at the fixed fixture
commits. It takes the exact common toolchain and build-profile digests, the
three exact manifest, transport and verification coordinates, the exact Final verification UUID, and the independently pinned public signing key. It resolves each package by its
source and exact profile, and fails if the expected admission is absent,
ambiguous or different. Mid must have a v3 sealed dependency record naming
the same current signed Base admission, including its original lock pin,
build key, manifest, transport, verification, attestation and log identities.

The evidence check also compares every exact source-tree entry, each own
module's normalized import root and ordered direct import part digests,
each separately sealed observer view and the synthetic root bytes. It checks
the full replay roster, including inherited modules, from the sealed kernel
and axiom evidence. It does not substitute this evidence check for a kernel
replay or trust a source's claim that it compiles.

The first Final verification used ordinary fallback after preparation timed out.
It remains a passing historical verification, not evidence of registry reuse.
This qualifier targets the separate, already public revision
`64bd08b14dd7c7eb4b04bb30d4bc2cdb7a722d68`. Its `registry-final` subtree is
identical to the original `dcad7ca1ba2bf2946a792004647a8764b60bfef1` at Git tree
`f5dd3769849f257787aaeed86a421acde648974b`. The raw Lake lock SHA-256 is
`a21ad5968efeb76a498344211248eb6d9be09825fdca5361bb86fd2481e7682e` in both.
The workflow checks both trees and locks before any client measurement. Its
report names the original and repeat revisions separately. It rejects the
original run as evidence for the repeat, regardless of its verdict. No proof
is retried or submitted by this workflow.

The stock Lake trial follows the exact Final lock (Alt and Mid direct, Base
inherited). Its fresh lazy arm loads all three exact maps, fetches only the
five modules actually used, verifies all fifteen restored artifacts and
compiles only Final. The deliberately unused sixth module must remain
unfetched. The cold arm builds the same used closure locally. The warm arm
must request and compile nothing. The workflow independently checks Final's sealed ordinary passing worker
attestation and log inclusion using the same three exact earlier signed
admissions. The counted registry build must have used all three selections
in lock order, without a fallback, and all seven configured kernels must
accept the full replay of all modules, including unused Alt. The optional
capture status is reported separately from the verdict. Final's client-side
build and QED's worker verification are separate measurements. The workflow performs no QED writes
or proof submissions and checks current admission eligibility again before
writing its report.
