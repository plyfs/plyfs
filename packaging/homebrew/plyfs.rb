# typed: false
# frozen_string_literal: true

class Plyfs < Formula
  desc "Cross-platform VFS mounter and CowGit CoW Git sandboxes"
  homepage "https://plyfs.github.io/"
  url "https://github.com/plyfs/plyfs/releases/download/v0.5.2/plyfs-macos-mit-0.5.2-universal.tar.gz"
  version "0.5.2"
  sha256 "a553a1330cf39c899d285bd8ab7083f310f2ba7b1aabebe3b599fe9e3129d9c8"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_linux do
    on_intel do
      url "https://github.com/plyfs/plyfs/releases/download/v0.5.2/plyfs-linux-mit-0.5.2-x86_64-static.tar.gz"
      sha256 "0735e03f7a96e6de0f5ee4ceee1493094edb94752165308dfe0f18c8e0f5cc42"
    end

    on_arm do
      url "https://github.com/plyfs/plyfs/releases/download/v0.5.2/plyfs-linux-mit-0.5.2-aarch64-static.tar.gz"
      sha256 "6e351fd1378be4e1bb075d8c65fd55df3f65882cab1743d74182147e88a58111"
    end
  end

  def install
    prefix.install Dir["*"]
  end

  def caveats
    <<~EOS
      Installed tools:
        - plyfs / plyfs-inspect : zero-extract image inspection (28+ formats; Linux also includes FUSE3 mounter)
        - cowgit / git-cow      : instant Copy-on-Write Git sandboxes, worktrees & 14-tool MCP server

      Verify environment readiness:
        plyfs doctor
        cowgit doctor
    EOS
  end

  test do
    assert_match "plyfs 0.5.2", shell_output("#{bin}/plyfs --version")
    assert_match "cowgit", shell_output("#{bin}/cowgit --version")
    assert_match "cowgit", shell_output("#{bin}/git-cow --version")

    mcp_out = pipe_output("#{bin}/cowgit mcp", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
    assert_match "sandbox_create", mcp_out
    assert_match "worktree_remove", mcp_out
  end
end
