/**
 * @file overlay_filters.h
 *
 * Pure-MIT Backend decorators for CowGit Windows overlays:
 *   - ExcludeTopBackend     : hides specified top-level entries (e.g. `.git`)
 *   - IncludePrefixBackend  : exposes only specified relative prefixes + ancestors
 *   - VirtualGitfileBackend : exposes a virtual read-only `/.git` gitfile
 *   - create_filtered_overlay(): applies FrontendConfig filter options uniformly
 */

#pragma once

#include "unionfs/overlayfs.h"
#include "vfsbridge/vfsbridge.h"

#include <memory>
#include <string>
#include <vector>

std::unique_ptr<Backend> make_exclude_top_backend(
    std::unique_ptr<Backend> inner,
    std::vector<std::wstring> exclude_top_names);

std::unique_ptr<Backend> make_exclude_prefix_backend(
    std::unique_ptr<Backend> inner,
    std::vector<std::wstring> exclude_prefixes);

std::unique_ptr<Backend> make_include_prefix_backend(
    std::unique_ptr<Backend> inner,
    std::vector<std::wstring> include_prefixes);

std::unique_ptr<Backend> make_submount_backend(
    std::unique_ptr<Backend> inner,
    const std::wstring &mount_prefix);

std::unique_ptr<Backend> make_virtual_gitfile_backend(
    const std::wstring &gitdir_target);

std::unique_ptr<OverlayFs> create_filtered_overlay(
    std::unique_ptr<Backend> upper,
    std::vector<std::unique_ptr<Backend>> lowers,
    const FrontendConfig &config);

std::unique_ptr<OverlayFs> create_filtered_overlay(
    std::unique_ptr<Backend> upper,
    std::vector<std::unique_ptr<Backend>> lowers,
    const FrontendConfig &config,
    const BackendCacheHints &cache_hints);
