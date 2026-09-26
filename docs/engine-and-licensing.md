# Engine, dependencies and licensing (reference)

Written 2026-09-26 for ACSF Venice Guard 0.1.2, still accurate for 0.1.3. Not legal advice.

## What we rely on jooray's code for

The "engine" container runs jooray's `venice-e2ee-proxy` and `venice-e2ee` (GPL-3.0), pinned to commits `c28a46acd711` and `7bb004c0180c`. It ships unmodified in `vendor/engine-src.tar.gz`. We use it for verification only. It never sees your chats or your Venice key, and it can reach the internet only through the Auditor's allowlist.

What it does for us:

| Job | Also checked by our own code? |
|---|---|
| Intel TDX quote check (DCAP): Intel certificate chain, revocation lists, firmware (TCB) status | No. This is the main thing we depend on. |
| NVIDIA GPU check: send the GPU evidence to NVIDIA (NRAS), verify NVIDIA's signed answer | No |
| Nonce bound into the quote | Yes, the Auditor (`auditor/tdx.py`) |
| Debug mode off | Yes, the Auditor |
| Signing key bound into the quote | Yes, the Auditor |
| Per-reply signature recovers to the attested key | Yes, the Auditor (`auditor/secp256k1.py`) |

## What we did differently from his code

1. Out-of-date lockfile: his `package-lock.json` did not match his `package.json`. We ship our own reviewed lockfile (`engine/package-lock.json`).
2. Per-reply check: his receipt check reports Venice's current attestation as "pre-ACI". Venice returns `workload_keyset_digest` but no `workload_id`. We can't tell whether Venice changed the format or the code hasn't caught up. We don't use that path. Instead we use Venice's documented `/api/v1/tee/signature` check: the signer must equal the enclave key from a full attestation within 10 minutes. The engine and the Auditor each check this on their own.
3. The upstream-session check that needed `tee.redpill.ai` was removed. That host is no longer reachable.
4. Stricter than his defaults:
   - gateway-made signatures are refused
   - reused signatures are refused
   - retries happen only on 429 and 5xx errors, never on a failed GPU or firmware check
   - an attestation older than 10 minutes blocks the reply
5. We never edit his files. We add our own entry point, `engine/acsf-engine.ts`, next to them.

## What building our own engine would take

The goal would be to replace the two jobs above that only his code does.

| Piece | Rough size | Difficulty |
|---|---|---|
| Intel DCAP quote verification: parse the quote, walk the PCK certificate chain to Intel's root, check CRLs, fetch and verify TCB info and QE identity, map to UpToDate / OutOfDate | about 600 to 1,000 lines plus test vectors | Hard. Formats are strict and mistakes are silent. |
| NVIDIA GPU verification: build the NRAS request, check the nonce, verify the JWT against NVIDIA's key set, read the per-GPU verdicts | about 100 to 200 lines | Moderate |
| Move it into the Auditor (Python) and drop the engine container | Changes to the CLI, Quadlets and tests | Moderate |

What we'd gain:
- no GPL code
- one language
- one fewer container
- a fully independent implementation

A possible shortcut is a published DCAP verification library (Intel's own, or others), if its license suits. Check each license before relying on it.

When it's worth doing: only if you want to publish or sell the Guard under a license other than GPL-3.0. For private use on your own machines, the GPL costs you nothing.

## GPL-3.0, in plain terms

Full text and official FAQ: [GNU GPL v3](https://www.gnu.de/documents/gplv3.en.html), [GPL FAQ](https://www.gnu.org/licenses/gpl-faq.en.html).

You may do these freely, with no obligations:
- run the code
- change it
- keep it in a private repo
- use it on any number of your own machines
- run it as a service (GPL-3.0 has no network clause)

Obligations start when you give copies to someone else (a public repo, handing over images, selling it):
- That part must stay GPL-3.0, with full source offered.
- The license and notices must be kept, and your changes stated.
- No extra restrictions may be added.

What that covers here:
- The engine part (his code plus `engine/acsf-engine.ts`) would have to be GPL-3.0.
- The Gate and Auditor are separate programs that talk to the engine over HTTP. That is generally treated as a separate work, so they could carry any license.

## Common licenses at a glance

More detail and side-by-side comparisons: [choosealicense.com](https://choosealicense.com/licenses/) and its [appendix](https://choosealicense.com/appendix/).

| License | Type | You must | You don't have to | Typical use |
|---|---|---|---|---|
| MIT | Permissive | Keep the copyright and license notice | Share your source; use the same license | Small libraries, max adoption |
| BSD 2-/3-Clause | Permissive | Keep the notice (3-Clause: don't use their name to promote) | Share source | Same as MIT |
| Apache-2.0 | Permissive + patents | Keep notices, include NOTICE file, mark changed files; grants patent rights | Share source | Company-backed open source |
| MPL-2.0 | Weak copyleft (per file) | Share changes to the MPL files themselves | Open your other files | Mixing open and closed code |
| LGPL-2.1/3.0 | Weak copyleft (library) | Share changes to the library; let users swap it | Open the app that links to it | Libraries used by closed apps |
| GPL-2.0/3.0 | Strong copyleft | License the whole combined program under GPL when you distribute it; share source | Anything if you only use it privately | Tools you want to stay open |
| AGPL-3.0 | Network copyleft | Same as GPL, plus share source with users who reach it over a network | - | Server software you want to stay open |
| Unlicense / CC0 | Public domain | Nothing | Anything | Giving code away completely |
| Proprietary ("All rights reserved") | Closed | Whatever your terms say | - | Private or commercial code; the default if you pick no license |

For this project:
- Private repo: no license file needed. It is "all rights reserved" by default, and jooray's GPL files keep their own license inside `vendor/`.
- If you go public: GPL-3.0 for the whole repo is the simplest choice. Or you could make the Gate and Auditor MIT or Apache-2.0 and keep the engine GPL-3.0.
- Replacing the engine with our own code would free you to choose any license.
