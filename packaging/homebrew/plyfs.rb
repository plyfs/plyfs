# typed: false
# frozen_string_literal: true

class Plyfs < Formula
  desc "Cross-platform VFS mounter and CowGit CoW Git sandboxes"
  homepage "https://plyfs.github.io/"
  url "https://github.com/plyfs/plyfs/releases/download/v0.3.2/plyfs-macos-mit-0.3.2-universal.tar.gz"
  version "0.3.2"
  sha256 "72b30fa26b1936e98cc15938e95adece4ec9d55172aa935dffe120d5761ce125"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_linux do
    on_intel do
      url "https://github.com/plyfs/plyfs/releases/download/v0.3.2/plyfs-linux-mit-0.3.2-x86_64-static.tar.gz"
      sha256 "22b5059760c5fc70d1d54f2c5d3c649406d0f486b0052ea1f1b42d65ecce8dda"
    end

    on_arm do
      url "https://github.com/plyfs/plyfs/releases/download/v0.3.2/plyfs-linux-mit-0.3.2-aarch64-static.tar.gz"
      sha256 "2fb0da9b07d27eeca6034e39f958f356ed7e68c4497a17a4c0c3f566afc3a00c"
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
