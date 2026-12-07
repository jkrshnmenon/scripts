# Edit this configuration file to define what should be installed on
# your system.  Help is available in the configuration.nix(5) man page
# and in the NixOS manual (accessible by running ‘nixos-help’).

{ config, pkgs, ... }:

let

  niri-taskbar = pkgs.rustPlatform.buildRustPackage {
    pname = "niri-taskbar";
    version = "unstable";
    src = pkgs.fetchFromGitHub {
      owner = "lawngnome";
      repo = "niri-taskbar";
      rev = "main";
      hash = "sha256-PN+7s3KnbIdUSs+PmY3A80x//tIQu2aqaW/vN7gXTRU=";
    };
    cargoHash = "sha256-WRc1+ZVhiIfmLHaczAPq21XudI08CgVhlIhVcf0rmSw=";
    nativeBuildInputs = with pkgs; [ pkg-config ];
    buildInputs = with pkgs; [ gdk-pixbuf atk gtk3 pango cairo ];
  };

  limusic = let
    pname = "limusic";
    version = "1.4.0";
    src = pkgs.fetchurl {
      url = "https://github.com/SimoHypers/limusic/releases/download/v${version}/limusic_${version}_amd64.AppImage";
      hash = "sha256-ElOA5HOMRNb71aUvo8AWFfzt5NzLrnSUfxhdhG5lk0A=";
    };
    appimageContents = pkgs.appimageTools.extractType2 { inherit pname version src; };
  in pkgs.appimageTools.wrapType2 {
    inherit pname version src;
    extraInstallCommands = ''
      install -Dm444 ${appimageContents}/limusic.desktop $out/share/applications/limusic.desktop
      substituteInPlace $out/share/applications/limusic.desktop \
        --replace-fail 'Exec=limusic-app' 'Exec=limusic'
      cp -r ${appimageContents}/usr/share/icons $out/share/
      chmod -R u+w $out/share/icons
      for f in $out/share/icons/hicolor/*/apps/limusic-app.png; do
        ln -s limusic-app.png "$(dirname "$f")/Limusic-app.png"
      done
    '';
  };

  mpris-miniplayer = pkgs.stdenv.mkDerivation rec {
    pname = "mpris-miniplayer";
    version = "2.2.0";
    src = pkgs.fetchFromGitHub {
      owner = "ChrisLauinger77";
      repo = "mpris-miniplayer";
      rev = "v${version}";
      hash = "sha256-3y4B77uiRNBlmpPKOnv/GAuNg3DOxj12m+EG0ZMIUqc=";
    };
    nativeBuildInputs = with pkgs; [
      meson ninja vala pkg-config gettext
      desktop-file-utils appstream
      dbus  # provides dbus-run-session (used by meson tests)
      wrapGAppsHook4
    ];
    buildInputs = with pkgs; [ glib gtk4 libadwaita libsoup_3 ];
  };

in
{
  imports =
    [ # Include the results of the hardware scan.
      ./hardware-configuration.nix
      <home-manager/nixos>
    ];

  home-manager.useGlobalPkgs = true;
  home-manager.useUserPackages = true;
  home-manager.users.jay = import ./home.nix;

  # Bootloader.
  boot.loader.systemd-boot.enable = true;
  boot.loader.efi.canTouchEfiVariables = true;
  boot.initrd.luks.devices."cryptroot".device = "/dev/disk/by-uuid/b2c5176e-ea57-4f6a-9c35-1f728fdacff5";

  networking.hostName = "nixos"; # Define your hostname.
  # networking.wireless.enable = true;  # Enables wireless support via wpa_supplicant.

  # Configure network proxy if necessary
  # networking.proxy.default = "http://user:password@proxy:port/";
  # networking.proxy.noProxy = "127.0.0.1,localhost,internal.domain";

  # Enable networking
  networking.networkmanager.enable = true;

  # ZeroTier virtual networking.
  services.zerotierone.enable = true;

  # NetBird virtual networking.
  services.netbird.enable = true;

  # pcscd for yubikey-manager and other smartcard support.
  services.pcscd.enable = true;

  # Set your time zone.
  time.timeZone = "America/Los_Angeles";

  # Select internationalisation properties.
  i18n.defaultLocale = "en_US.UTF-8";

  i18n.extraLocaleSettings = {
    LC_ADDRESS = "en_US.UTF-8";
    LC_IDENTIFICATION = "en_US.UTF-8";
    LC_MEASUREMENT = "en_US.UTF-8";
    LC_MONETARY = "en_US.UTF-8";
    LC_NAME = "en_US.UTF-8";
    LC_NUMERIC = "en_US.UTF-8";
    LC_PAPER = "en_US.UTF-8";
    LC_TELEPHONE = "en_US.UTF-8";
    LC_TIME = "en_US.UTF-8";
  };

  # Enable the X11 windowing system.
  services.xserver.enable = true;

  # Enable the GNOME Desktop Environment.
  services.displayManager.gdm.enable = true;
  services.desktopManager.gnome.enable = true;

  # Configure keymap in X11
  services.xserver.xkb = {
    layout = "us";
    variant = "";
  };

  # Enable CUPS to print documents.
  services.printing.enable = true;

  # Enable sound with pipewire.
  services.pulseaudio.enable = false;
  security.rtkit.enable = true;
  security.sudo.wheelNeedsPassword = false;
  security.pam.services.login.enableGnomeKeyring = true;

  # Password policy: enforce password quality when changing passwords via passwd.
  # Min 12 chars, at least 1 upper, 1 lower, 1 digit, 1 symbol; not based on username.
  security.pam.services.passwd.rules.password.pwquality = {
    control = "requisite";
    modulePath = "${pkgs.libpwquality.lib}/lib/security/pam_pwquality.so";
    order = config.security.pam.services.passwd.rules.password.unix.order - 10;
    settings = {
      retry = 3;
      minlen = 12;
      ucredit = -1;
      lcredit = -1;
      dcredit = -1;
      ocredit = -1;
      difok = 4;
      usercheck = 1;
      enforce_for_root = true;
    };
  };

  # Password aging defaults for accounts (existing users: apply with `chage`).
  security.loginDefs.settings = {
    PASS_MAX_DAYS = 90;
    PASS_MIN_DAYS = 1;
    PASS_WARN_AGE = 14;
  };

  # Anti-virus: ClamAV daemon, signature updater, and a daily scheduled scan.
  services.clamav = {
    daemon.enable = true;
    updater.enable = true;
    scanner.enable = true;
  };

  services.gnome.gnome-keyring.enable = true;
  services.pipewire = {
    enable = true;
    alsa.enable = true;
    alsa.support32Bit = true;
    pulse.enable = true;
    # If you want to use JACK applications, uncomment this
    #jack.enable = true;

    # use the example session manager (no others are packaged yet so this is enabled by default,
    # no need to redefine it in your config for now)
    #media-session.enable = true;
  };

  # Enable touchpad support (enabled default in most desktopManager).
  # services.xserver.libinput.enable = true;

  # Define a user account. Don't forget to set a password with ‘passwd’.
  users.users.jay = {
    isNormalUser = true;
    description = "Jay";
    extraGroups = [ "networkmanager" "wheel" "docker" "kvm" ];
    packages = with pkgs; [
    #  thunderbird
    ];
    shell = pkgs.zsh;
  };

  # Install firefox.
  programs.firefox.enable = true;
  programs.niri.enable = true;
  programs.xwayland.enable = true;
  programs.xfconf.enable = true;

  # Screen sharing on Niri: route the default portal to GNOME so Discord (and
  # other Electron/WebRTC apps) can find org.freedesktop.portal.ScreenCast.
  # See https://github.com/niri-wm/niri/discussions/3223
  xdg.portal = {
    enable = true;
    xdgOpenUsePortal = true;
    extraPortals = [
      pkgs.xdg-desktop-portal-gtk
      pkgs.xdg-desktop-portal-gnome
    ];
    config.common.default = [ "gnome" ];
  };

  environment.sessionVariables.ELECTRON_OZONE_PLATFORM_HINT = "wayland";

  programs.git.enable = true;


  programs.zsh.enable = true;

  # Run dynamically-linked generic-Linux binaries.
  programs.nix-ld.enable = true;
  programs.nix-ld.libraries = with pkgs; [
    stdenv.cc.cc.lib
    zlib
    openssl
    curl
    glib
    libgcc
    libglvnd            # libGL, libGLX, libEGL
    libGL
    fontconfig
    freetype
    dbus
    xorg.libX11
    xorg.libXext
    xorg.libXrender
    xorg.libXrandr
    xorg.libXfixes
    xorg.libXcursor
    xorg.libXi
    xorg.libXcomposite
    xorg.libXdamage
    xorg.libXtst
    xorg.libxcb
    xorg.xcbutil
    xorg.xcbutilwm
    xorg.xcbutilimage
    xorg.xcbutilkeysyms
    xorg.xcbutilrenderutil
    xcb-util-cursor
    libxkbcommon
    nss
    nspr
    alsa-lib
    cups
    expat
    at-spi2-atk
    at-spi2-core
    pango
    cairo
    gtk3
    gdk-pixbuf
    wayland
  ];

  # Bluetooth
  hardware.bluetooth.enable = true;
  services.blueman.enable = true;

  # Docker
  virtualisation.docker.enable = true;
  virtualisation.docker.package = pkgs.docker_29;
  virtualisation.docker.daemon.settings = {
    insecure-registries = [
      "suitedocker.shell.phish"
      "floordocker.shell.phish"
    ];
  };

  # Provide /bin/bash for scripts with hardcoded shebangs
  system.activationScripts.binbash = ''
    ln -sf ${pkgs.bash}/bin/bash /bin/bash
  '';

  # Firmware updates
  services.fwupd.enable = true;

  # Allow unfree packages
  nixpkgs.config.allowUnfree = true;
  environment.pathsToLink = [ "/lib" ];

  nix.settings.experimental-features = [ "nix-command" "flakes" ];

  # List packages installed in system profile. To search, run:
  # $ nix search wget
  environment.systemPackages = with pkgs; [
    wget
    git-lfs
    fzf
    zsh-fzf-tab
    cargo
    uv
    python3
    python3Packages.pip
    python3Packages.virtualenvwrapper
    python3Packages.virtualenv
    go
    nodejs
    ghostty
    nerd-fonts.fira-code
    font-awesome
    roboto
    discord
    vesktop
    zoom-us
    xwayland-satellite
    btop
    vscode-fhs
    gcc
    clang
    llvm
    llvm.dev
    gnumake
    # Linux kernel development and VM testing.
    qemu_kvm
    bc
    bison
    flex
    pkg-config
    ncurses
    elfutils
    pahole
    perl
    cpio
    openssl.dev
    glibc.static
    p7zip
    zip
    python3Packages.ptpython
    md-tui
    superfile
    yq-go
    csvlens
    niri-taskbar
    limusic
    mpris-miniplayer
    playerctl
    wdisplays
    pavucontrol
    networkmanagerapplet
    blueman
    fuzzel
    zenity
    swaybg
    waybar
    swaylock
    bat
    pay-respects
    rbenv
    xclip
    ruff
    ripgrep
    google-cloud-sdk
    swayidle
    mako
    libnotify
    poweralertd
    alsa-utils
    ncdu
    github-cli
    unzip
    lshw
    dmidecode
    rsync
    shellcheck
    kubectl
    parallel
    jnv
    file
    jdk21
    maven
    procps
    jq
    nodejs
    net-tools
    sshuttle
    tshark
    gdb
    tree
    openssl
    ninja
    pkgs.netbird-ui
    cmake
    nghttp2.dev
    openssl
    pkg-config
    ipset
    tmux
    usbutils
    libfido2
    yubikey-manager
  ];

  # Some programs need SUID wrappers, can be configured further or are
  # started in user sessions.
  # programs.mtr.enable = true;
  # programs.gnupg.agent = {
  #   enable = true;
  #   enableSSHSupport = true;
  # };

  # List services that you want to enable:

  # Enable the OpenSSH daemon.
  # services.openssh.enable = true;

  # Open ports in the firewall.
  # networking.firewall.allowedTCPPorts = [ ... ];
  # networking.firewall.allowedUDPPorts = [ ... ];
  # Or disable the firewall altogether.
  # networking.firewall.enable = false;

  # Allow traffic from Docker/Podman bridge interfaces.
  networking.firewall.extraCommands = ''
    iptables -I nixos-fw 1 -i br-+ -j nixos-fw-accept
  '';

  # This value determines the NixOS release from which the default
  # settings for stateful data, like file locations and database versions
  # on your system were taken. It‘s perfectly fine and recommended to leave
  # this value at the release version of the first install of this system.
  # Before changing this value read the documentation for this option
  # (e.g. man configuration.nix or on https://nixos.org/nixos/options.html).
  system.stateVersion = "25.11"; # Did you read the comment?

  # Low-battery desktop notifications via UPower + mako.
  systemd.user.services.poweralertd = {
    description = "Power alerter using UPower";
    wantedBy = [ "graphical-session.target" ];
    partOf = [ "graphical-session.target" ];
    after = [ "graphical-session.target" ];
    serviceConfig = {
      ExecStart = "${pkgs.poweralertd}/bin/poweralertd";
      Restart = "on-failure";
    };
  };

  # Secureframe agent (Fleet orbit + osquery), unpacked from secureframe-agent.deb.
  # Binaries live statefully in /opt/orbit (orbit self-updates there); config and
  # enroll secret are in /etc/default/orbit. osqueryd runs via nix-ld.
  systemd.services.orbit = {
    description = "Orbit osquery (Secureframe/Fleet agent)";
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    wantedBy = [ "multi-user.target" ];
    startLimitIntervalSec = 0;
    serviceConfig = {
      EnvironmentFile = "/etc/default/orbit";
      ExecStart = "/opt/orbit/bin/orbit/orbit -- --host_identifier specified --specified_identifier 305989e4-2084-4e0e-a799-140660218d44:1aeedc35-686b-4562-a4c0-282bba77687f:f3962b8e-d86e-4d59-b9df-96bdabf1f75f";
      Restart = "always";
      RestartSec = 1;
      KillMode = "control-group";
      TimeoutStartSec = 0;
      CPUQuota = "20%";
    };
  };

  # Auto power-profile: performance when charging or >80%, power-saver when <30%,
  # balanced otherwise. Polled every 30s and also triggered on AC plug/unplug.
  systemd.services.auto-power-profile = {
    description = "Switch power-profiles-daemon profile based on battery state";
    after = [ "power-profiles-daemon.service" ];
    wants = [ "power-profiles-daemon.service" ];
    serviceConfig.Type = "oneshot";
    path = [ pkgs.power-profiles-daemon pkgs.coreutils ];
    script = ''
      bat=/sys/class/power_supply/BAT1
      [ -r "$bat/capacity" ] || exit 0
      pct=$(cat "$bat/capacity")
      status=$(cat "$bat/status")

      if [ "$status" = "Charging" ] || [ "$status" = "Full" ] || [ "$pct" -gt 80 ]; then
        target=performance
      elif [ "$pct" -lt 30 ]; then
        target=power-saver
      else
        target=balanced
      fi

      current=$(powerprofilesctl get)
      if [ "$current" != "$target" ]; then
        powerprofilesctl set "$target"
      fi
    '';
  };

  systemd.timers.auto-power-profile = {
    description = "Periodic auto-power-profile check";
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnBootSec = "30s";
      OnUnitActiveSec = "30s";
      AccuracySec = "5s";
      Unit = "auto-power-profile.service";
    };
  };

  # React immediately to AC plug/unplug instead of waiting for the next poll.
  services.udev.extraRules = ''
    SUBSYSTEM=="power_supply", KERNEL=="ACAD", RUN+="${pkgs.systemd}/bin/systemctl --no-block start auto-power-profile.service"
  '';

}
