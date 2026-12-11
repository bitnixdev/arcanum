{lib}: let
  inherit (lib) concatMapStringsSep escapeShellArg optionalString toList;

  # Generate a bash snippet that populates `arcanum_identity_args` with
  # `-i <path>` for every candidate identity file that exists on disk.
  # Leading `~/` is safely expanded against `$HOME` without unquoting.
  # When no candidate exists, prints a diagnostic to stderr and exits with
  # `missingExitCode` (default 1).
  mkIdentityArgsSnippet = {
    identity,
    missingExitCode ? 1,
  }: let
    candidates = map toString (toList identity);
    quotedCandidates = concatMapStringsSep " " escapeShellArg candidates;
  in ''
    arcanum_identity_candidates=(${quotedCandidates})
    arcanum_identity_args=()
    arcanum_checked_identities=()
    if [ "''${#arcanum_identity_candidates[@]}" -gt 0 ]; then
      for _arcanum_candidate in "''${arcanum_identity_candidates[@]}"; do
        case "$_arcanum_candidate" in
          "~/"*)
            if [ -z "''${HOME:-}" ]; then
              arcanum_checked_identities+=("$_arcanum_candidate (HOME unset)")
              continue
            fi
            _arcanum_candidate="''${HOME%/}/''${_arcanum_candidate#"~/"}"
            ;;
        esac
        arcanum_checked_identities+=("$_arcanum_candidate")
        if [ -f "$_arcanum_candidate" ]; then
          arcanum_identity_args+=(-i "$_arcanum_candidate")
        fi
      done
    fi

    if [ "''${#arcanum_identity_args[@]}" -eq 0 ]; then
      if [ "''${#arcanum_checked_identities[@]}" -eq 0 ]; then
        echo "No arcanum identity files configured" >&2
      else
        printf 'No arcanum identity file found (checked:%s)\n' "$(printf ' %s' "''${arcanum_checked_identities[@]}")" >&2
      fi
      exit ${toString missingExitCode}
    fi
  '';

  # Generate the bash decryption script body shared by NixOS and nix-darwin.
  mkSystemDecryptScript = {
    pkgs,
    identity,
    storeSource,
    dest,
    owner,
    group,
    permissions,
    makeDirectory,
    directoryPermissions,
  }: ''
    set -euo pipefail

    SRC=${escapeShellArg storeSource}
    DEST=${escapeShellArg dest}

    if [ ! -f "$SRC" ]; then
      echo "Encrypted secret not found: $SRC" >&2
      exit 1
    fi

    ${mkIdentityArgsSnippet {
      inherit identity;
      missingExitCode = 1;
    }}

    TARGET_DIR=$(dirname "$DEST")
    CREATED_DIR=0
    ${optionalString makeDirectory ''
      if [ ! -d "$TARGET_DIR" ]; then
        mkdir -p "$TARGET_DIR"
        chmod 0700 "$TARGET_DIR"
        CREATED_DIR=1
      fi
    ''}

    if [ -d "$DEST" ]; then
      echo "Destination path is a directory: $DEST" >&2
      if [ "$CREATED_DIR" -eq 1 ]; then
        rmdir "$TARGET_DIR" 2>/dev/null || true
      fi
      exit 1
    fi

    umask 077
    TMP_FILE=$(${pkgs.coreutils}/bin/mktemp "''${TARGET_DIR%/}/.arcanum-XXXXXX")
    cleanup() {
      rm -f -- "$TMP_FILE"
      if [ "$CREATED_DIR" -eq 1 ]; then
        rmdir "$TARGET_DIR" 2>/dev/null || true
      fi
    }
    trap cleanup EXIT

    ${pkgs.rage}/bin/rage -d "''${arcanum_identity_args[@]}" -o "$TMP_FILE" "$SRC"

    chown ${escapeShellArg "${owner}:${group}"} "$TMP_FILE"
    chmod ${escapeShellArg permissions} "$TMP_FILE"
    mv -f -- "$TMP_FILE" "$DEST"

    ${
      if directoryPermissions != null
      then ''
        chown ${escapeShellArg "${owner}:${group}"} "$TARGET_DIR"
        chmod ${escapeShellArg directoryPermissions} "$TARGET_DIR"
      ''
      else
        optionalString makeDirectory ''
          if [ "$CREATED_DIR" -eq 1 ]; then
            chown ${escapeShellArg "${owner}:${group}"} "$TARGET_DIR"
            chmod '0555' "$TARGET_DIR"
          fi
        ''
    }

    trap - EXIT
  '';
in {
  inherit mkIdentityArgsSnippet mkSystemDecryptScript;
}
