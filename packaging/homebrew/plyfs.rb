# typed: false
# frozen_string_literal: true

class Plyfs < Formula
  desc "Cross-platform VFS mounter and CowGit CoW Git sandboxes"
  homepage "https://plyfs.github.io/"
  url "https://github.com/plyfs/plyfs/releases/download/v0.3.2/plyfs-macos-mit-0.3.2-universal.tar.gz"
  version "0.3.2"
  sha256 "91cd58708dc1c6c5606a5908b03693bc73a4383aa3fd3a41da9fa2a7e96f35ee"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_linux do
    on_intel do
      url "https://github.com/plyfs/plyfs/releases/download/v0.3.2/plyfs-linux-mit-0.3.2-x86_64-static.tar.gz"
      sha256 "1d1c4710d7ca60c86ed9116e3e20b24338b036a19cadb33f31e7b5e01bb9377c"
    end

    on_arm do
      url "https://github.com/plyfs/plyfs/releases/download/v0.3.2/plyfs-linux-mit-0.3.2-aarch64-static.tar.gz"
      sha256 "e48d98dadd04f9103a0a249f7c64c52db923b99d29f1806104951d44f101dd31"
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
    assert_match "plyfs 0.3.2", shell_output("#{bin}/plyfs --version")
    assert_match "cowgit", shell_output("#{bin}/cowgit --version")
    assert_match "cowgit", shell_output("#{bin}/git-cow --version")

    mcp_out = pipe_output("#{bin}/cowgit mcp", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
    assert_match "sandbox_create", mcp_out
    assert_match "worktree_remove", mcp_out
  end
end
