# Home Assistant on ix

This repository exports `nixosModules.ix`. The `nixos-config` flake imports it
into the `ix` host; Home Assistant, Matter Server and OTBR use that host's pinned
Nixpkgs. The module assumes ix's `end0` LAN interface, its ZBT-2 Thread radio,
and the existing `amunoz` backup destination.

- `services.nix` configures Home Assistant Core, the LAN proxy, and Recorder.
- `lighting-policy.nix` and the lighting modules define motion, manual controls,
  and scene defaults. See [lighting](LIGHTING.md).
- `thread.nix` configures Matter and Thread; see [clock sync](MATTER_TIME_SYNC.md).
- `roborock-cleaning.nix` and `ha-components/` package the [cleaning flow](ROBOROCK.md).
- `measurement-backup.nix` and `.py` encrypt measurement snapshots; see
  [backup and recovery](HOME_ASSISTANT_BACKUP.md). General system backups remain
  in `nixos-config`.

Accounts, registries, dashboards, edited scenes, credentials, databases, Matter
fabrics, and Thread datasets remain on ix. This is a source split, not a state
migration or an activation.

Run `python3 -B -m unittest discover -s tests` from this checkout. Some tests use
Nix to evaluate the policy. HA runtime tests need matching dependencies (see the
lighting runbook); the Matter PAA tests also run in the package check phase.
