# Arcanum

A Rust-based file encryption tool that provides secure file management with support for multiple recipients and seamless integration with Nix-based projects.

## Overview

Arcanum is a command-line utility for encrypting and managing sensitive files using the [age](https://github.com/FiloSottile/age) encryption format. It's designed to work well in development environments, particularly those using Nix, by providing a simple interface for encrypting secrets and configuration files.

## Features

- **Post-Quantum Encryption**: Native ML-KEM-768 + X25519 (`age1pq1...` / `age1tagpq1...`) key generation, encryption, and decryption via `age` 0.13
- **File Encryption/Decryption**: Encrypt and decrypt files using age encryption
- **Multiple Recipients**: Support for encrypting files to multiple recipients
- **In-place Editing**: Edit encrypted files directly without manual decrypt/encrypt cycles
- **Re-keying**: Update encryption keys for existing files
- **Merge Conflict Resolution**: Handle merge conflicts in encrypted files
- **Nix Integration**: Generate cache files for Nix-based projects
- **Legacy Migration**: Decrypt and re-key existing X25519 and SSH-encrypted files with `AGE_PQC_REQUIRED` / `AGE_PQC_WARNINGS` support

## Installation

### Nix / NixOS

The flake exposes `packages.<system>.arcanum`, `overlays.default`, and integration
modules for NixOS, nix-darwin, Home Manager, and nix-chips development shells.
Use either the overlay:

```nix
{
  inputs.arcanum.url = "github:bitnixdev/arcanum";

  outputs = {nixpkgs, arcanum, ...}: {
    nixosConfigurations.example = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        arcanum.nixosModules.default
        ({pkgs, ...}: {
          nixpkgs.overlays = [arcanum.overlays.default];
          environment.systemPackages = [pkgs.arcanum];
        })
      ];
    };
  };
}
```

Or reference the package without an overlay:

```nix
environment.systemPackages = [
  inputs.arcanum.packages.${pkgs.system}.arcanum
];
```

The other module outputs are:

```nix
arcanum.darwinModules.default
arcanum.homeManagerModules.default
arcanum.chipsModules.default
```

Pass `chipsModules.default` through `modules.chips` when using nix-chips:

```nix
chips.lib.mkFlake {
  inherit inputs;
  modules.chips = [arcanum.chipsModules.default];
  nixpkgs.overlays = [arcanum.overlays.default];
}
```

Build or run from the flake directly:

```bash
nix build github:bitnixdev/arcanum
nix run github:bitnixdev/arcanum -- --help
```

### Using Cargo

```bash
cargo install --path .
```

## Versioning and releases

Pushes to `master` publish the SemVer declared in `Cargo.toml` as a GitHub
release, with binaries for Linux, macOS, and Windows. Bump the package version
before pushing; the release fails rather than overwrite an existing tag.

## Usage

### Basic Commands

#### Encrypt a file

```bash
arcanum encrypt <plaintext-file> <encrypted-file>
```

#### Decrypt a file

```bash
arcanum decrypt <encrypted-file> <plaintext-file>
```

#### Decrypt to stdout (for Git textconv)

```bash
arcanum textconv <encrypted-file>
```

Example Git setup:

```bash
git config diff.arcanum.textconv "arcanum textconv %f"
```

```gitattributes
secrets/*.age diff=arcanum
```

#### Edit an encrypted file

```bash
arcanum edit <encrypted-file>
```

Opens the decrypted content in your default editor, then re-encrypts after editing. When run
inside a nix-chips dev shell, it also updates the configured decrypted destination for that
secret without requiring `direnv reload`. Relative encrypted-file paths are resolved from the
project root, so the command behaves the same way from any directory in the project.

#### Re-encrypt files

```bash
arcanum rekey <encrypted-file>
```

Re-encrypts a file to all configured recipients. Useful when adding new recipients or rotating keys.

#### Resolve merge conflicts

```bash
arcanum merge <encrypted-file>
```

Helps resolve merge conflicts in encrypted files by providing a clean merge interface.

#### Show plaintext diffs for changed secrets

```bash
arcanum diff [--from <rev>] [--vcs auto|jj|git] [encrypted-file ...]
```

Shows unified plaintext diffs for changed age-encrypted files. By default, jj diffs the working-copy
parent (`jj diff -r @-`), so the most recently committed change remains visible when the working copy
is empty. Git uses staged/working-tree changes. Use `--from` to compare an arbitrary jj revset,
bookmark, git commit, or branch with the jj working-copy parent or Git working tree.

#### Generate a post-quantum identity

```bash
arcanum keygen -o ~/.config/age/keys.txt
```

Generates a hybrid post-quantum ML-KEM-768 + X25519 identity (`AGE-SECRET-KEY-PQ-1...`) with `0600`
permissions and prints the corresponding `age1pq1...` public key to stderr. Pass `-y <identity>` to
derive the public recipient key(s) from an existing identity file.

#### List configured files and recipients

```bash
arcanum list [--full]
```

Lists each configured secret file, its post-quantum status (`[pq]`, `[legacy]`, `[plugin]`, or
`[mixed - INVALID]`), and its recipients. Long post-quantum recipient keys are abbreviated unless
`--full` is passed.

#### Generate cache file

```bash
arcanum cache
```

Regenerates the cache file for the current project. This is needed when adding new files or changing recipients.

### Identity Management

By default, Arcanum looks for identities in the following order:

1. Explicit `--identity <path>` flag(s)
2. `$XDG_CONFIG_HOME/age/keys.txt` and `$XDG_CONFIG_HOME/arcanum/key.txt` (when `XDG_CONFIG_HOME` is set)
3. `~/.config/age/keys.txt` and `~/.config/arcanum/key.txt` (and platform config dir equivalents)
4. Legacy SSH fallbacks: `~/.ssh/id_ed25519` and `~/.ssh/id_rsa`

Use the `--identity` flag to specify an explicit identity file:

```bash
arcanum --identity ~/.config/age/keys.txt decrypt secrets.age secrets.txt
```

For Nix modules, `arcanum.identity` defaults to `/etc/arcanum/key.txt` on NixOS and nix-darwin, and
`~/.config/age/keys.txt` in Home Manager and nix-chips dev shells. It also accepts a list of
candidate identity paths (for example, `["/etc/arcanum/key.txt" "/etc/ssh/ssh_host_ed25519_key"]`),
passing `-i` for each file that exists on disk so hosts and users can transition from SSH keys to
post-quantum age identities without downtime.

### Post-Quantum Migration

Per [age's post-quantum guidance](https://age-encryption.org/pq-warning), legacy X25519 and SSH keys
are deprecated for encryption and cannot be mixed with post-quantum (`age1pq1...` / `age1tagpq1...`)
recipients in the same file.

To migrate existing secrets:

1. Generate post-quantum keys for each user and host (`arcanum keygen -o ~/.config/age/keys.txt` or `arcanum keygen -o /etc/arcanum/key.txt`).
2. Replace legacy recipients with `age1pq1...` / `age1tagpq1...` recipients in your Nix configuration.
3. Run `arcanum cache`, verify with `arcanum list`, and re-encrypt with `arcanum rekey`.

Arcanum warns whenever legacy non-PQ keys or files are used and respects the standard environment variables:

- `AGE_PQC_REQUIRED`: `ALLOW_INSECURE` (default), `ALLOW_ONLY_DECRYPT` (blocks encrypting to legacy recipients), or `YES` (blocks both encrypting and decrypting legacy files).
- `AGE_PQC_WARNINGS`: unset (default warnings), `VERBOSE` (include legacy key/stanza details), or `SILENCE_I_KNOW_ITS_NOT_SAFE`.

## Configuration

Arcanum uses a configuration system that defines:

- **Files**: Which files should be encrypted and their destination paths
- **Recipients**: Who can decrypt the files (post-quantum `age1pq1...` / `age1tagpq1...` keys, or legacy age/SSH keys during migration)
- **Permissions**: File and directory permissions for decrypted files
- **Ownership**: User and group ownership settings

The configuration is typically managed through Nix expressions when used in Nix-based projects.

## Project Structure

When used in a project, Arcanum expects:

- Configuration defining files and recipients
- Encrypted files stored in a designated directory (commonly `secrets/`)
- Cache files for performance optimization
