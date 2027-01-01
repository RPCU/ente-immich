{
  pkgs,
  ...
}:
{
  packages = with pkgs; [
    go
    gofumpt
    golines
  ];
}
