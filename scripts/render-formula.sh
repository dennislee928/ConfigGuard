#!/usr/bin/env bash
# Render the Homebrew formula for a release from its SHA256SUMS file.
# Usage: scripts/render-formula.sh v0.1.0 SHA256SUMS > configguard.rb
set -euo pipefail
tag="$1"; sums="$2"
version="${tag#v}"
sha() { grep " configguard-${tag}-$1.tar.gz\$" "$sums" | cut -d' ' -f1; }
url() { echo "https://github.com/dennislee928/ConfigGuard/releases/download/${tag}/configguard-${tag}-$1.tar.gz"; }
cat <<RUBY
class Configguard < Formula
  desc "Find, explain, fix and verify secrets in container and CI configuration"
  homepage "https://github.com/dennislee928/ConfigGuard"
  version "${version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "$(url aarch64-apple-darwin)"
      sha256 "$(sha aarch64-apple-darwin)"
    end
    on_intel do
      url "$(url x86_64-apple-darwin)"
      sha256 "$(sha x86_64-apple-darwin)"
    end
  end

  on_linux do
    on_arm do
      url "$(url aarch64-unknown-linux-gnu)"
      sha256 "$(sha aarch64-unknown-linux-gnu)"
    end
    on_intel do
      url "$(url x86_64-unknown-linux-gnu)"
      sha256 "$(sha x86_64-unknown-linux-gnu)"
    end
  end

  def install
    bin.install "configguard"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/configguard --version")
  end
end
RUBY
