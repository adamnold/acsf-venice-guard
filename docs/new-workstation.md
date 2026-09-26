# Installing ACSF Venice Guard on another Fedora workstation

The source of truth is the private GitHub repo `adamnold/acsf-venice-guard`. Every release is a tag (for example `v0.1.4`). Nothing secret is in the repo: no key, no tokens, no evidence logs. Those are created on each machine.

## What each machine needs

- Fedora with KDE (KWallet), Podman 5, and your user logged in.
- `sudo dnf install -y podman libsecret git iproute curl python3 gh`
- The Venice API key, typed only into `acsf-venice-guard set-key` (never pasted into any AI tool).
- OpenChamber installed, if you want the GUI there too.

## Option A: from the private repo (needs internet)

```bash
gh auth login                      # once per machine, pick GitHub.com + browser login
mkdir -p ~/local-installs && cd ~/local-installs
gh repo clone adamnold/acsf-venice-guard
cd acsf-venice-guard
git checkout v0.1.4                # the release you want
./host/acsf-venice-guard install
acsf-venice-guard set-key
acsf-venice-guard start
acsf-venice-guard isolation
acsf-venice-guard lockdown         # quit OpenChamber first
```

`install` takes the pinned engine source from `vendor/engine-src.tar.gz` (hash-checked against `pins.env`), so GitHub is not contacted for the engine. It still downloads the npm packages (checked against the lockfile hashes), the Python wheels (pinned by hash) and the two base images (pinned by digest).

## Option B: fully offline (images copied from a working machine)

On the working machine:

```bash
acsf-venice-guard export-bundle
```

This writes `~/acsf-venice-guard-<version>-offline-bundle.tar` and prints its sha256. It contains the three built images and their IDs. It contains no key and no tokens.

Copy that file and the release (a clone of the repo, or the `.tar.gz`) to the new machine by USB or Tailscale, then:

```bash
sha256sum ~/acsf-venice-guard-*-offline-bundle.tar    # must match what export-bundle printed
cd ~/local-installs/acsf-venice-guard
./host/acsf-venice-guard install --from-bundle ~/acsf-venice-guard-0.1.4-offline-bundle.tar
acsf-venice-guard set-key
acsf-venice-guard start
acsf-venice-guard isolation
acsf-venice-guard lockdown
```

The install stops if any image ID differs from the bundle's manifest. The bundle and the release must be the same version.

## After either option

- `start` must show every model ready and 16/16 guard tests passing.
- `isolation` must show only `OK` lines.
- Each machine gets its own tokens and its own evidence logs. Evidence logs are not copied between machines.

## Saving changes

When a new version is made:

```bash
cd ~/local-installs/acsf-venice-guard
git pull
git checkout v<new version>
```

Then follow that version's upgrade steps in `docs/phase-2-go-live.md`.

## License note

`vendor/engine-src.tar.gz` is jooray's venice-e2ee-proxy and venice-e2ee, unmodified, GPL-3.0, with their LICENSE files. Keeping it in a private repo for your own machines is fine. If you ever give the Guard (or its engine image) to someone outside ACSF, GPL-3.0 requires offering them the engine source, including `engine/acsf-engine.ts`, under GPL-3.0.
