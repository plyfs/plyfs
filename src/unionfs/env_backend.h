#pragma once
#include "vfsbridge/backend.h"
#include <memory>

// Validates the index and checks for missing segments. Images are opened lazily.
std::unique_ptr<Backend> make_env_backend(const std::wstring &manifest);
