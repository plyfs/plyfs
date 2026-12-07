# typed: false
# frozen_string_literal: true

class Plyfs < Formula
  desc "Cross-platform VFS mounter and CowGit CoW Git sandboxes"
  homepage "https://plyfs.github.io/"
  url "https://github.com/plyfs/plyfs/releases/download/v0.3.3/plyfs-macos-mit-0.3.3-universal.tar.gz"
  version "0.3.3"
  sha256 "475a1094197a28716feae48d4f412a5e61b5a896816d924cf8a54167cd0ea657"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_linux do
    on_intel do
      url "https://github.com/plyfs/plyfs/releases/download/v0.3.3/plyfs-linux-mit-0.3.3-x86_64-static.tar.gz"
      sha256 "21f4c24a80de3ee0755f62d7ea732f0d5b0f23e6f45e83fa2e34541ac5379c2a"
    end

    on_arm do
      url "https://github.com/plyfs/plyfs/releases/download/v0.3.3/plyfs-linux-mit-0.3.3-aarch64-static.tar.gz"
      sha256 "d58cc6cf7b532de478589dc4157c2fd4f2299961aad1978161f5aabb28f45ea7"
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
    assert_match "plyfs 0.3.3", shell_output("#{bin}/plyfs --version")
    assert_match "cowgit", shell_output("#{bin}/cowgit --version")
    assert_match "cowgit", shell_output("#{bin}/git-cow --version")

    mcp_out = pipe_output("#{bin}/cowgit mcp", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
    assert_match "sandbox_create", mcp_out
    assert_match "worktree_remove", mcp_out
  end
end
