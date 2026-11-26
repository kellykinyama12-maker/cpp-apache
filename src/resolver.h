#pragma once

// Maps a decoded URL path onto the document root the way dart-apache's
// RequestResolver (and Apache) do: DirectoryIndex, a 301 for a directory
// without its trailing slash, PATH_INFO after the first segment that names a
// mapped script, and no escape from the root. Differences from dart-apache:
//   - containment is checked on the canonical path, so a symlink or junction
//     pointing outside the root is refused, not followed;
//   - on Windows, names that alias another file (alternate data streams
//     "x.php::$DATA", trailing dots or spaces, device names such as NUL) are
//     refused, so a script mapping cannot be bypassed to read its source.

#include <filesystem>
#include <memory>
#include <string>
#include <string_view>

#include "config.h"
#include "fsutil.h"

namespace ca {

struct Resolution {
  enum class Kind : uint8_t { File, Script, Redirect, Forbidden, NotFound };
  Kind kind = Kind::NotFound;
  std::filesystem::path file;             // File and Script
  const ScriptMapping* script = nullptr;  // Script; null for a CGI-directory program without a mapping
  std::string script_name;                // Script: URL path of the script (SCRIPT_NAME)
  std::string path_info;                  // Script: the rest of the URL path (PATH_INFO)
  std::string location;                   // Redirect
  FileInfo info;                          // File and Script: from the resolver's stat
  // File: the file, already open, when the resolver opened it to check it
  // (Linux); otherwise the handler opens `file`.
  std::shared_ptr<File> handle;
  // File: the whole file in memory (the static cache); used instead of
  // `handle` or `file` when set.
  std::shared_ptr<const std::string> content;
};

// `url_path` is decoded; `raw_path` and `query` rebuild the redirect target.
Resolution resolve(const Config& config, std::string_view url_path, std::string_view raw_path,
                   std::string_view query);

}  // namespace ca
