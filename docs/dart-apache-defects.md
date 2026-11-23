# Defects found in dart-apache during the C++ port

These defects were found in `dart-apache` (the Dart web server) while porting
it to cpp-apache. The Dart code is not changed by the port. Defects in the
Dart QUIC stack are tracked separately in
[cpp-quiche/docs/dart-quiche-defects.md](../../cpp-quiche/docs/dart-quiche-defects.md)
(D1-D28).

| # | Severity | Area | Summary |
|---|---|---|---|
| A1 | High | Request resolver (Windows) | PHP source is served as a static file through Windows name aliases (`app.php::$DATA`, `app.php.`) |

## A1. PHP source disclosure through Windows name aliases

**Location:** `lib/src/request_resolver.dart`, `RequestResolver.resolve`
(lines 87-154). A segment is treated as a PHP script only if its name ends
with `.php`, and otherwise `FileSystemEntity.typeSync` decides whether it is
a static file.

**Evidence:** on Windows, the file system opens `app.php` for several other
names:

- `app.php::$DATA` (the file's default alternate data stream);
- `app.php.` (Win32 strips trailing dots, and trailing spaces);
- case variants (handled: the check lower-cases the name).

None of the first two ends with `.php`, so the resolver returns
`Resolution.staticFile` and the static handler sends the file's bytes.
Reproduced against an unmodified dart-apache (`dart run bin/dart_apache.dart
--root=DIR`, PHP 8.3 php-cgi) with `curl --path-as-is`:

| Request | Response |
|---|---|
| `GET /app.php` | 200, the script's output (`secret`) |
| `GET /app.php::$DATA` | 200 `application/octet-stream`, the PHP source |
| `GET /app.php.` | 200 `application/octet-stream`, the PHP source |
| `GET /app.php%20` | 404 (not reproduced) |

**Impact:** anyone can read the source of every PHP file on a Windows
deployment, including configuration files with database credentials and
application secrets (`wp-config.php`, Laravel's `config/*.php` when under
the root). This is the classic IIS `::$DATA` vulnerability.

**Suggested fix:** on Windows, refuse path segments that contain `:` or
`\`, and those ending in `.` or space; also refuse reserved device names
(`CON`, `NUL`, `COM1`, ...). Decide script handling on the name the file
system resolves, not the requested name.

**cpp-apache:** `resolver.cpp` refuses `:` and `\` (403) and trailing
dots, trailing spaces and device names (404) on Windows. Covered by the
"Resolver refuses traversal, hidden files and aliases" test.

## Intentional differences (not defects)

- **Symlinks and junctions leaving the document root:** dart-apache checks
  containment lexically, so it follows them, as Apache with `FollowSymLinks`
  and nginx do by default. cpp-apache resolves the real path (on Windows with
  `GetFinalPathNameByHandleW`, since MinGW's `std::filesystem::canonical`
  does not resolve junctions) and refuses targets outside the root.
- **PHP without a configured handler:** dart-apache always runs `.php`
  through `php-cgi` by default and lists `index.php` first in DirectoryIndex.
  cpp-apache runs scripts only with an explicit mapping (`--php-cgi`,
  `--php-fpm`, `--cgi`, `--fastcgi`). Without one, `index.php` is not an
  index, and `.php`, `.phtml` and `.phar` files get 403, so a deployment that
  forgot its PHP handler does not publish its code.
