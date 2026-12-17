{
  description = "jcloud — end-to-end encrypted file client (full-screen TUI, Zig)";

  # nixpkgs provides Zig (pinned to the 0.17 series below, matching
  # `.zigversion` / `minimum_zig_version` = 0.17.1) and the libc
  # toolchain via stdenv.
  #
  # The Zig libraries under `libs/` are git submodules, and Nix's git
  # fetcher does not recurse into submodules (a plain
  # `nix build .#client` in this repo gets empty libs/ dirs). So each
  # library is also declared as a `flake = false` input pinned (by
  # revision) to exactly the commit recorded for that submodule, and
  # the build assembles its source tree from whichever is present
  # (see `sourceTree`): the checked-out libs/ when building from a
  # `path:` flake (the normal local case — no network needed, and
  # uncommitted lib changes are included), otherwise the pinned
  # inputs (needs read access to those GitHub repos, just like
  # cloning the submodules). Keep the input revisions in sync with
  # `git submodule status` when a submodule is bumped.
  #
  #   nix build path:.            # -> result/bin/client
  #   nix build .#client          # same, via the pinned lib inputs above
  #   nix run path:. -- --help    # run the client
  #   nix develop                 # Zig 0.17.1, git
  #   nix flake check path:.      # builds the client + runs `zig build test`
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    # libs/ submodules, pinned to the SHAs in `git submodule status`
    # (git+https, not github:, so fetching uses the git protocol):
    TypeHelper.url = "git+https://github.com/JordanGrant3D/TypeHelper?rev=233c004d4f4e61574a6bc3593f87cc2f1dbc7600";
    TypeHelper.flake = false;
    jnetworking.url = "git+https://github.com/JordanGrant3D/jnetworking?rev=dc3a4f8143edf5c3fe45f388505634e41befda37";
    jnetworking.flake = false;
    jprotocol.url = "git+https://github.com/JordanGrant3D/jprotocol?rev=7f0f88295aa7495c3dceed44f7290ab396e95525";
    jprotocol.flake = false;
    jqueue.url = "git+https://github.com/JordanGrant3D/jqueue?rev=84608e3b8fe5aba586bb66e375c998e20dc4bc1b";
    jqueue.flake = false;
    jtotp.url = "git+https://github.com/JordanGrant3D/jtotp?rev=eb92a9026dbfe7cf2786eca9abb9f0c738ab9d2d";
    jtotp.flake = false;
    jvalidate.url = "git+https://github.com/JordanGrant3D/jvalidate?rev=ad98a05bc423e131e1a1805ab0b3bfd36d50eb02";
    jvalidate.flake = false;

    # client's TUI dependency (tui.zig + its tint/zigantic deps),
    # pinned to the revs in client/build.zig.zon (and tui's/zigantic's
    # own). The source tree rewrites their zon URL deps to local paths
    # (see `sourceTree`) so the build needs no network. Keep in sync
    # when bumping the revs there.
    tui.url = "git+https://github.com/muhammad-fiaz/tui.zig?rev=275640aeb1088aab04c62538f4961cb9ef16a6fb";
    tui.flake = false;
    tint.url = "github:muhammad-fiaz/tint.zig/0.0.2";
    tint.flake = false;
    zigantic.url = "github:muhammad-fiaz/zigantic/0.0.5";
    zigantic.flake = false;
  };

  outputs =
    { self, nixpkgs, ... }@inputs:
    let
      inherit (nixpkgs) lib;

      # The client targets Linux and macOS. (The pinned nixpkgs no
      # longer carries x86_64-darwin, so Nix packages Linux and
      # Apple Silicon macOS; `zig build release` still cross-builds
      # an Intel macOS binary.)
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = lib.genAttrs systems;

      # client/ and libs/ from this tree, without VCS dirs, zig caches
      # (incl. client's local zig-pkg package cache), previous
      # `zig-out` builds, or a stray locally-built `client/client`
      # binary. In a git (`path:`-less) copy the libs/ dirs come out
      # empty (submodules are not recursed into): `sourceTree` below
      # falls back to the pinned lib inputs for any library missing
      # here.
      appSrc = lib.cleanSourceWith {
        src = self;
        filter =
          path: _type:
          let
            selfStr = toString self;
            pathStr = toString path;
            # `filter` paths may be absolute (store path) or
            # relative to the source root, depending on the nixpkgs
            # version — handle both, with the root itself as ".".
            rel =
              let
                r =
                  if pathStr == selfStr || pathStr == "." then
                    "."
                  else if lib.hasPrefix "${selfStr}/" pathStr then
                    lib.removePrefix "${selfStr}/" pathStr
                  else
                    pathStr;
              in
              lib.removePrefix "./" r;
            parts = lib.splitString "/" rel;
          in
          rel == "."
          || (
            builtins.elem (builtins.head parts) [
              "client"
              "libs"
            ]
            && !(builtins.elem ".git" parts)
            && !(builtins.elem ".zig-cache" parts)
            && !(builtins.elem "zig-out" parts)
            && !(builtins.elem "__pycache__" parts)
            && !(builtins.elem "zig-pkg" parts)
            && rel != "client/client"
          );
      };

      # Packages for one system.
      mkPkgs =
        system:
        let
          pkgs = import nixpkgs { inherit system; };

          # Zig 0.17.1 is required (see `.zigversion`). Prefer the
          # versioned 0.17-series package so a future nixpkgs bump to
          # Zig 0.18 (which may change std APIs this code uses) cannot
          # silently break the build; fail loudly instead.
          zig =
            let
              z = pkgs.zig_0_17 or pkgs.zig;
            in
            if lib.hasPrefix "0.17." z.version then
              z
            else
              throw ''
                jcloud requires Zig 0.17.1 (see .zigversion), but the
                pinned nixpkgs provides Zig ${z.version}. Update the
                nixpkgs input (`nix flake update nixpkgs`) to a rev
                that ships zig_0_17.
              '';

          # Source tree the derivation builds from: client/ from this
          # tree, plus libs/<name> for every submodule dependency (the
          # layout client/build.zig.zon expects: `../libs/<name>`).
          # Each library comes from the checked-out libs/ tree when it
          # is actually present in this flake copy (`path:` builds),
          # else from its pinned flake input (plain `.`/`git+file:`
          # builds — see the header comment). The TUI deps come from
          # the pinned tui/tint/zigantic inputs (in ../deps/); their
          # zon URL deps are rewritten to those local paths so the
          # build needs no network.
          libNames = [
            "TypeHelper"
            "jnetworking"
            "jprotocol"
            "jqueue"
            "jtotp"
            "jvalidate"
          ];
          libSrc =
            name:
            if builtins.pathExists (appSrc + "/libs/${name}/build.zig") then
              appSrc + "/libs/${name}"
            else
              inputs.${name};
          sourceTree = pkgs.runCommand "jcloud-client-source" { } ''
            mkdir -p $out/libs $out/deps
            cp -r ${appSrc}/client $out/
            cp -r ${inputs.tui} $out/deps/tui
            cp -r ${inputs.tint} $out/deps/tint
            cp -r ${inputs.zigantic} $out/deps/zigantic
            ${lib.concatMapStringsSep "\n" (name: "cp -r ${libSrc name} $out/libs/${name}") libNames}
            chmod -R u+w $out
            # Offline TUI deps: point client's tui dep (and tui's and
            # zigantic's tint/zigantic deps) at ../deps/* instead of
            # their git/tarball URLs. The replacement zons keep the
            # upstream name/version/fingerprint/paths; bump them
            # together with the inputs above.
            sed -i 's|.*\.tui = .*|.tui = .{ .path = "../deps/tui" },|' $out/client/build.zig.zon
            cat > $out/deps/tui/build.zig.zon <<'ZON'
            .{
                .name = .tui,
                .version = "0.1.0",
                .fingerprint = 0xca9f4dd1d5dd9ca7,
                .minimum_zig_version = "0.17.0",
                .dependencies = .{
                    .tint = .{ .path = "../tint" },
                    .zigantic = .{ .path = "../zigantic" },
                },
                .paths = .{ "build.zig", "build.zig.zon", "src", "examples", "LICENSE", "README.md" },
            }
            ZON
            cat > $out/deps/zigantic/build.zig.zon <<'ZON'
            .{
                .name = .zigantic,
                .version = "0.0.5",
                .fingerprint = 0x1fba9aa888c5185b,
                .minimum_zig_version = "0.17.0",
                .dependencies = .{
                    .tint = .{ .path = "../tint" },
                },
                .paths = .{ "src", "examples", "build.zig", "build.zig.zon", "README.md", "LICENSE" },
            }
            ZON
          '';

          # cd into client/ from wherever the previous phase left the
          # builder (build/check/install run in one shell and `cd`
          # persists; sourceRoot may be relative).
          cdClient = ''
            if [ -f build.zig ] && [ -f src/client.zig ]; then
              :
            elif [ -d client ]; then
              cd client
            elif [ -d "''${sourceRoot:-.}/client" ]; then
              cd "''${sourceRoot:-.}/client"
            elif [ -d "$TMPDIR/''${sourceRoot:-.}/client" ]; then
              cd "$TMPDIR/''${sourceRoot:-.}/client"
            else
              cd client
            fi
          '';

          # The client executable (full-screen TUI). Pure Zig standard
          # library + libc; no system libraries beyond stdenv.
          client = pkgs.stdenv.mkDerivation {
            pname = "jcloud-client";
            version = "1.0.0"; # matches client/src/client.zig VERSION

            src = sourceTree;

            nativeBuildInputs = [ zig ];

            # The nix sandbox has no usable $HOME cache, so give Zig
            # writable caches under $TMPDIR. No network is needed:
            # every dependency is a local path under ../libs/ or
            # ../deps/.
            buildPhase = ''
              runHook preBuild
              export ZIG_GLOBAL_CACHE_DIR="$TMPDIR/zig-global-cache"
              export ZIG_LOCAL_CACHE_DIR="$TMPDIR/zig-local-cache"
              export HOME="$TMPDIR"
              ${cdClient}
              chmod -R u+w .
              zig build -Doptimize=ReleaseSafe
              runHook postBuild
            '';

            # `zig build test` for the client core and TUI. Runs as
            # part of `nix build` and of `nix flake check`.
            doCheck = true;
            checkPhase = ''
              runHook preCheck
              export ZIG_GLOBAL_CACHE_DIR="$TMPDIR/zig-global-cache"
              export ZIG_LOCAL_CACHE_DIR="$TMPDIR/zig-local-cache"
              export HOME="$TMPDIR"
              ${cdClient}
              chmod -R u+w .
              zig build test
              runHook postCheck
            '';

            installPhase = ''
              runHook preInstall
              ${cdClient}
              install -Dm755 zig-out/bin/client $out/bin/client
              runHook postInstall
            '';

            meta = {
              description = "jcloud client — end-to-end encrypted file client with a full-screen TUI (Zig)";
              mainProgram = "client";
              platforms = lib.platforms.linux ++ lib.platforms.darwin;
            };
          };

          # Everything `nix develop` needs to work on the client in a
          # plain (non-Nix) checkout:
          #   cd client && zig build -Doptimize=ReleaseSafe
          #   cd client && zig build test
          devShell = pkgs.mkShell {
            packages = [
              zig
              pkgs.git # submodules under libs/
            ];

            shellHook = ''
              echo "jcloud client dev shell: zig $(zig version)"
              echo "  build:  (cd client && zig build -Doptimize=ReleaseSafe)"
              echo "  test:   (cd client && zig build test)"
            '';
          };
        in
        {
          inherit
            pkgs
            zig
            client
            devShell
            ;
        };

      # macOS builds need an SDK; only build/check on Linux by default,
      # but evaluate packages/apps for all supported systems.
      checkSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllCheckSystems = lib.genAttrs checkSystems;
    in
    {
      packages = forAllSystems (
        system:
        let
          p = mkPkgs system;
        in
        {
          inherit (p) client;
          default = p.client;
        }
      );

      apps = forAllSystems (
        system:
        let
          p = mkPkgs system;
          clientApp = {
            type = "app";
            program = "${p.client}/bin/client";
            meta.description = "jcloud client — end-to-end encrypted file client (full-screen TUI)";
          };
        in
        {
          client = clientApp;
          default = clientApp;
        }
      );

      devShells = forAllSystems (
        system:
        let
          p = mkPkgs system;
        in
        {
          default = p.devShell;
        }
      );

      # `nix flake check`: builds the client and runs its
      # `zig build test` suite via doCheck.
      checks = forAllCheckSystems (
        system:
        let
          p = mkPkgs system;
        in
        {
          inherit (p) client;
          default = p.client;
        }
      );

      formatter = forAllSystems (system: (mkPkgs system).pkgs.nixfmt-tree);
    };
}
