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
