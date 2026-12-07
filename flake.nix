{
  description = "Declarative Home Assistant on ix";

  outputs = { self }: {
    nixosModules.ix = import ./default.nix;
  };
}
