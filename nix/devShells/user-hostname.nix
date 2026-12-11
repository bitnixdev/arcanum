{
  config,
  pkgs,
  lib,
  ...
}: {
  imports = [
    ./default.nix
  ];

  config = {
    dir.project = "$PWD";

    arcanum.defaultRecipients = [
      # Generate a post-quantum identity with:
      #   arcanum keygen -o ~/.config/age/keys.txt
      # Then add the resulting `age1pq1...` public key here (or print it later with
      # `arcanum keygen -y ~/.config/age/keys.txt`).
      # Legacy SSH and X25519 keys are deprecated for encryption and cannot be mixed
      # with post-quantum recipients; see https://age-encryption.org/pq-warning
    ];
  };
}
