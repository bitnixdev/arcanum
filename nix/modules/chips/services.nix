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
      missingExitCode = 1;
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

    ${pkgs.rage}/bin/rage -d "''${arcanum_identity_args[@]}" -o "$tmp" "$src"
    chmod 600 "$tmp"

    if [ -f "$dest" ] && cmp -s "$tmp" "$dest"; then
      rm -f -- "$tmp"
    else
      mv -f -- "$tmp" "$dest"
    fi
    trap - EXIT
  '';
in {
  imports = [];

  options = {};

  config = {
    arcanum.identity = mkDefault "~/.config/age/keys.txt";

    devShell = let
      filesWithDest = filterAttrs (n: secret: secret.dest != null) cfg.files;
    in {
      # nix-chips runs setup hooks once per cache generation, so every
      # `direnv reload` re-decrypts; an unchanged destination is left untouched.
      hooks.arcanum-decrypt = mkIf (filesWithDest != {}) {
        phase = "secrets";
        script = concatStringsSep "\n" (
          mapAttrsToList (
            name: secret:
              escapeShellArgs [
                decryptSecret
                "${cfg.relativeRoot}/${secret.source}"
                secret.dest
              ]
          )
          filesWithDest
        );
      };
    };
  };
}
