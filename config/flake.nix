{
  inputs = {
    nixcfg.url = "github:TDung09122010/nixcfg";
  };

  outputs =
    { nixcfg, ... }:
    {
      nixosConfigurations = {
        inherit (nixcfg.nixosConfigurations) nixos;
      };
    };
}}
