{
  lib,
  pkgs,
  config,
  ...
}:
with lib; let
  sharedLib = import ../shared/lib.nix {inherit lib;};
  cfg = config.arcanum;

  decryptSecret = pkgs.writeShellScript "decrypt" ''
    set -euo pipefail

    src="$1"
    dest="$2"

    if [ ! -f "$src" ]; then
      echo "Encrypted Secret Not Found: $src" >&2
      exit 0
    fi

    ${sharedLib.mkIdentityArgsSnippet {
      inherit (cfg) identity;
      missingExitCode = 0;
    }}

    if [ -d "$dest" ]; then
      echo "Destination path is a directory: $dest" >&2
      exit 1
    fi

    decrypted_dir=$(dirname "$dest")
    if [ ! -d "$decrypted_dir" ]; then
      mkdir -p "$decrypted_dir"
    fi

    umask 077
    tmp=$(${pkgs.coreutils}/bin/mktemp "''${decrypted_dir%/}/.arcanum-XXXXXX")
    trap 'rm -f -- "$tmp"' EXIT

    if ! ${pkgs.rage}/bin/rage -d "''${arcanum_identity_args[@]}" -o "$tmp" "$src"; then
      echo "Failed to decrypt $src, skipping" >&2
      exit 0
    fi

    chmod 600 "$tmp"
    mv -f -- "$tmp" "$dest"
    trap - EXIT
  '';

  filesWithDest = filterAttrs (n: secret: secret.dest != null) cfg.files;
in {
  imports = [../shared/default.nix];

  options = with types; {};

  config = {
    arcanum.identity = mkDefault "${config.home.homeDirectory}/.config/age/keys.txt";

    home.activation = {
      arcanum = lib.hm.dag.entryAfter ["writeBoundary"] (
        concatStringsSep "\n" (
          mapAttrsToList (
            name: secret:
              escapeShellArgs [
                decryptSecret
                "${cfg.relativeRoot}/${secret.source}"
                secret.dest
              ]
          )
          filesWithDest
        )
      );
    };
  };
}
