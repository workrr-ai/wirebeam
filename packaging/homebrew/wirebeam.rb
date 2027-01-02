class Wirebeam < Formula
  desc "Zero-bloat mesh WireGuard VPN built on Rust & Cloudflare"
  homepage "https://wirebeam.io"
  version "0.3.0"
  license "MIT"

  on_macos do
    # Immutable version-tagged GitHub Release URLs.
    # CI should populate each sha256 from the corresponding .sha256 release asset before publishing to a tap.
    if Hardware::CPU.arm?
      url "https://github.com/workrr-ai/wirebeam/releases/download/v#{version}/wirebeam-aarch64-apple-darwin.tar.gz"
      # sha256 "<populated-from-wirebeam-aarch64-apple-darwin.sha256>"
    else
      url "https://github.com/workrr-ai/wirebeam/releases/download/v#{version}/wirebeam-x86_64-apple-darwin.tar.gz"
      # sha256 "<populated-from-wirebeam-x86_64-apple-darwin.sha256>"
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
