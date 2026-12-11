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

  mkDaemon = name: {
    source,
    dest,
    owner,
    group,
    permissions,
    directoryPermissions,
    makeDirectory,
    ...
  }: let
    storeSource = "${cfg.relativeRoot}/${source}";
    script = pkgs.writeShellScript "${name}-key-decrypt" (
      sharedLib.mkSystemDecryptScript {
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
      }
    );
  in {
    serviceConfig = {
      RunAtLoad = true;
      KeepAlive = false;
      ProgramArguments = [
        "${script}"
      ];
    };
  };
in {
  imports = [../shared/default.nix];

  config = mkMerge (
    [
      {
        launchd.daemons =
          mapAttrs' (name: info: {
            name = "${name}-key";
            value = mkDaemon name info;
          })
          cfg.files;
      }
    ]
    ++ optional (options ? home-manager) {
      home-manager.sharedModules = [../home-manager/default.nix];
    }
  );
}
