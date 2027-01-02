cask "wirebeam" do
  arch arm: "aarch64", intel: "x86_64"

  version "0.2.13"
  # NOTE: Update sha256 values from the corresponding v0.2.13 release checksums before publishing to a tap.
  sha256 arm:   "2738fb150727e9ce968529cf47434b34e242521915d54c82f7d1e09fdb8f6c56",
         intel: "39beebe065ee4cd33d4d71cf6130bbb88f116f45668ebdd68e1bc17f2f8b6a19"

  url "https://wirebeam.io/releases/Wirebeam-#{arch}-apple-darwin.dmg"
  name "Wirebeam"
  desc "Zero-bloat WireGuard mesh VPN powered by Cloudflare"
  homepage "https://wirebeam.io"

  depends_on macos: ">= :sonoma"

  app "Wirebeam.app"

  zap trash: "~/.config/wirebeam"
end
