{
  lib,
  pkgs,
  config,
  options,
  ...
}: let
  inherit
    (lib)
    mkMerge
    optional
    mapAttrs'
    ;

  sharedLib = import ../shared/lib.nix {inherit lib;};
  cfg = config.arcanum;

  mkService = name: {
    source,
    dest,
    owner,
    group,
    permissions,
    directoryPermissions,
    makeDirectory,
    before,
    ...
  }: let
    storeSource = "${cfg.relativeRoot}/${source}";
  in {
    inherit before;
    description = "decrypt secret for ${name}";
    wantedBy = ["multi-user.target"];

    serviceConfig.Type = "oneshot";

    script = sharedLib.mkSystemDecryptScript {
      inherit
        pkgs
        storeSource
        dest
        owner
        group
        permissions
        makeDirectory
        directoryPermissions
        ;
      inherit (cfg) identity;
    };
  };
  #  arcanumOptions = ((import ../shared/arcanum.nix) {inherit lib pkgs config;}).options.arcanum;
in {
  imports = [../shared/default.nix];

  options = {
    #    arcanum = mkOption {
    #      type = attrsOf (submodule arcanumOptions);
    #    };
  };

  config = mkMerge (
    [
      {
        systemd.services = let
          units =
            mapAttrs' (name: info: {
              name = "${name}-key";
              value = mkService name info;
            })
            cfg.files;
        in
          units;
      }
    ]
    ++ optional (options ? home-manager) {
      home-manager.sharedModules = [../home-manager/default.nix];
    }
  );
}
