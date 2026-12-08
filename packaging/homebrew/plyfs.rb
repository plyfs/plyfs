# typed: false
# frozen_string_literal: true

class Plyfs < Formula
  desc "Cross-platform VFS mounter and CowGit CoW Git sandboxes"
  homepage "https://plyfs.github.io/"
  url "https://github.com/plyfs/plyfs/releases/download/v0.3.4/plyfs-macos-mit-0.3.4-universal.tar.gz"
  version "0.3.4"
  sha256 "6415733bd5913c971592d75b02b4562259193472b2ea2539bf75905fb57a791d"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_linux do
    on_intel do
      url "https://github.com/plyfs/plyfs/releases/download/v0.3.4/plyfs-linux-mit-0.3.4-x86_64-static.tar.gz"
      sha256 "ab41df4af2be061279d2ad42c52d49c3a363e1328a530b62a51360e9c3c4a592"
    end

    on_arm do
      url "https://github.com/plyfs/plyfs/releases/download/v0.3.4/plyfs-linux-mit-0.3.4-aarch64-static.tar.gz"
      sha256 "e31cd61219a9ffa8a127b9910ce149a0a2048add68a0d5fea9feee11c8e9fd8b"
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
    assert_match "plyfs 0.3.4", shell_output("#{bin}/plyfs --version")
    assert_match "cowgit", shell_output("#{bin}/cowgit --version")
    assert_match "cowgit", shell_output("#{bin}/git-cow --version")

    mcp_out = pipe_output("#{bin}/cowgit mcp", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
    assert_match "sandbox_create", mcp_out
    assert_match "worktree_remove", mcp_out
  end
end
