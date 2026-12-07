# OCI image for the Kagi Stalwart deployment (kagi-email/stalwart/helm).
#
# streamLayeredImage builds a script that writes the image tarball to stdout,
# so no copy of the image is kept in the Nix store. Push it with:
#
#   "$(nix build --print-out-paths .#container)" \
#     | skopeo copy docker-archive:/dev/stdin docker://<registry>/stalwart-mail:<tag>
#
# Compared with the Dockerfile image there is no shell, curl or HEALTHCHECK:
# the chart runs the binary directly and probes over HTTP. There is also no
# cap_net_bind_service file capability (the Nix store cannot carry one), so
# the pod needs the sysctl net.ipv4.ip_unprivileged_port_start=0 to bind
# ports below 1024 as UID 2000.
{
  lib,
  dockerTools,
  stalwart,
  tag ? null,
}:
let
  uid = 2000;
  gid = 2000;
in
dockerTools.streamLayeredImage {
  name = "stalwart-mail";
  inherit tag;

  contents = [
    # /etc/ssl/certs/ca-certificates.crt and friends. The chart points
    # SSL_CERT_FILE at that path when Redis TLS is enabled.
    dockerTools.caCertificates
    # /etc/passwd, /etc/group and nsswitch.conf with root, nobody and stalwart.
    (dockerTools.fakeNss.override {
      extraPasswdLines = [ "stalwart:x:${toString uid}:${toString gid}:Stalwart:/var/lib/stalwart:/sbin/nologin" ];
      extraGroupLines = [ "stalwart:x:${toString gid}:" ];
    })
  ];

  # Runs in the root of the customisation layer under fakeroot, so relative
  # paths are image paths. No enableFakechroot needed for mkdir/chown.
  fakeRootCommands = ''
    mkdir -p etc/stalwart var/lib/stalwart tmp
    chown ${toString uid}:${toString gid} etc/stalwart var/lib/stalwart
    chmod 1777 tmp
  '';

  config = {
    User = "${toString uid}:${toString gid}";
    WorkingDir = "/var/lib/stalwart";
    Entrypoint = [ (lib.getExe stalwart) ];
    Cmd = [
      "--config"
      "/etc/stalwart/config.json"
    ];
    ExposedPorts = lib.genAttrs (map (p: "${toString p}/tcp") [
      25
      110
      143
      443
      465
      587
      993
      995
      4190
      8080
    ]) (_: { });
    Volumes = {
      "/etc/stalwart" = { };
      "/var/lib/stalwart" = { };
    };
  };
}
