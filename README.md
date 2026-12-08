# Sealed Apple builder

Manual `workflow_dispatch` only. Supply a reviewed private commit SHA (40 lowercase hex characters). No release, installation, push trigger, or write permission is present.

Repository secret: `PRIVATE_SOURCE_SSH_KEY`, a read-only deploy key scoped to the approved private repository. Repository variable: `AGE_RECIPIENT`, a native age public recipient. No Environment or approval variable is required. First registration may create the default branch of a new empty repository; the workflow does not restrict dispatch to a branch name.

The private commit contains root `build-target.json` with schema 1 and one `subtree` of the form `projects/<identifier>`. Only that isolated subtree is exported and its `SOURCE-MANIFEST.json` file set, sizes and SHA-256 hashes checked. Other projects may coexist in the private repository. The selected subtree supplies `ci/build.py` and its own project-specific source. None of those names or contents are emitted to the public console.

The generic runner uses macOS15 / Xcode16.4, pinned public dependencies, authenticated SSH with a fixed official GitHub Ed25519 host key, and isolated rootless/roothide jobs. Keys and private Git objects are removed before executing source. The build subprocess receives an allowlisted environment without the key or GitHub credentials.

Only `sealed/evidence.tar.age` can be uploaded. Both successful and rejected builds seal raw logs and evidence. Encryption failure uploads nothing. Artifacts expire after three days. Cancellation/time limit may interrupt sealing; always-cleanup still runs on ordinary runner cancellation but runner destruction cannot guarantee a final artifact. No persistent cache is used. age decryption identity stays with the private operator.

Mach-O checks are static evidence, not an AMFI, device-load or feature-correctness guarantee. Unsupported metadata formats fail closed. The class data-pointer rule remains explicitly recorded-only pending an independent ABI policy review.
