class Wirebeam < Formula
  desc "Zero-bloat mesh WireGuard VPN built on Rust & Cloudflare"
  homepage "https://wirebeam.io"
  version "0.3.0"
  license "MIT"

  on_macos do
    # Immutable version-tagged GitHub Release URLs (checksums verified against v0.3.0 release assets).
    if Hardware::CPU.arm?
      url "https://github.com/workrr-ai/wirebeam/releases/download/v#{version}/wirebeam-aarch64-apple-darwin.tar.gz"
      sha256 "3aff886cbafb848849e472d952c8b9576e8600cafe5317eeb98d12ffb08ba4c3"
    else
      url "https://github.com/workrr-ai/wirebeam/releases/download/v#{version}/wirebeam-x86_64-apple-darwin.tar.gz"
      sha256 "4ea2539f22d808dc00e0a78df4b09647d79f556a5af618d6d87198a21bbdd669"
    end
  end

  def install
    bin.install "wirebeam"
    bin.install "wirebeam-daemon"
  end

  test do
    assert_match "wirebeam", shell_output("#{bin}/wirebeam version")
  end
end
