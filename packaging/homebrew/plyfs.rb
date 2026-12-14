# typed: false
# frozen_string_literal: true

class Plyfs < Formula
  desc "Cross-platform VFS mounter and CowGit CoW Git sandboxes"
  homepage "https://plyfs.github.io/"
  url "https://github.com/plyfs/plyfs/releases/download/v0.4.0/plyfs-macos-mit-0.4.0-universal.tar.gz"
  version "0.4.0"
  sha256 "79dc011d80f83e200fc7be2ccbf7d7982b78e59d83a483f76469c5f25cc93c90"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_linux do
    on_intel do
      url "https://github.com/plyfs/plyfs/releases/download/v0.4.0/plyfs-linux-mit-0.4.0-x86_64-static.tar.gz"
      sha256 "9a42bc4c915c31ff48449e9e7b0e5c32fb2ed89f184a2f2fce4d1a6b7978c612"
    end

    on_arm do
      url "https://github.com/plyfs/plyfs/releases/download/v0.4.0/plyfs-linux-mit-0.4.0-aarch64-static.tar.gz"
      sha256 "fd2a9ead852b9dd5075dc112c4115fa98b8156213106e2a2d34697fafff40220"
    end
  end

  def install
    prefix.install Dir["*"]
  end

  def caveats
    <<~EOS
      Installed tools:
        - plyfs / plyfs-inspect : zero-extract image inspection (28+ formats; Linux also includes FUSE3 mounter)
        - cowgit / git-cow      : instant Copy-on-Write Git sandboxes, worktrees & 11-tool MCP server

      Verify environment readiness:
        plyfs doctor
        cowgit doctor
    EOS
  end

  test do
    assert_match "plyfs 0.4.0", shell_output("#{bin}/plyfs --version")
    assert_match "cowgit", shell_output("#{bin}/cowgit --version")
    assert_match "cowgit", shell_output("#{bin}/git-cow --version")

    mcp_out = pipe_output("#{bin}/cowgit mcp", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
    assert_match "sandbox_create", mcp_out
    assert_match "worktree_remove", mcp_out
  end
end
