# Homebrew formula for Ward (not yet submitted to homebrew/core; install via local file or tap).
# SHA256 hashes verified against https://github.com/SHAURYASANYAL3/ward/releases/download/v0.7.0/SHA256SUMS.txt
class Ward < Formula
  desc "Capability-locked, dry-run-first automation scripting language"
  homepage "https://github.com/SHAURYASANYAL3/ward"
  version "0.7.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/SHAURYASANYAL3/ward/releases/download/v0.7.0/ward-macos-arm64.tar.gz"
      sha256 "48250dbd461c8b2dea53d8d2a910c29acf4e5ef86a86b8eb0cdb412b4c19f915"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/SHAURYASANYAL3/ward/releases/download/v0.7.0/ward-linux-x86_64.tar.gz"
      sha256 "d3f40a94c57546884a2aba73c7d651299084fba593dd4e114d4502fa2bcbba66"
    end
  end

  def install
    bin.install "ward"
  end

  test do
    assert_match "ward #{version}", shell_output("#{bin}/ward version")
  end
end
