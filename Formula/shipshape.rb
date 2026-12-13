# Homebrew formula for Shipshape, built from source at the latest commit on main.
# Nothing is published as a bottle or release; this repository is its own tap:
#
#   brew tap magellan-security/shipshape https://github.com/Magellan-Security/shipshape
#   brew install --HEAD magellan-security/shipshape/shipshape
class Shipshape < Formula
  desc "Read-only security audit of a GitHub organization with an HTML report"
  homepage "https://github.com/Magellan-Security/shipshape"
  license "Apache-2.0"
  head "https://github.com/Magellan-Security/shipshape.git", branch: "main"

  depends_on "rust" => :build

  # Homebrew runs `install` without network access, so the crates are fetched here first.
  def fetch
    system "cargo", "fetch", *std_cargo_fetch_args
  end

  def install
    system "cargo", "install", *std_cargo_args
  end

  test do
    assert_match "IAM-001", shell_output("#{bin}/shipshape checks")
    # The demo is a fictional organization: no token and no network.
    system bin/"shipshape", "demo", "--no-open", "--no-pdf", "--quiet", "--out", testpath/"demo"
    assert_path_exists testpath/"demo/report.html"
  end
end
