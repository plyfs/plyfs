#pragma once

#include "env_common.h"

namespace plyfs_env {

Json devdrive_status(const fs::path &path);
Json devdrive_plan(const fs::path &path, int slab_kib = 64, int idle_days = 14, int quota_gib = 50);

}  // namespace plyfs_env
