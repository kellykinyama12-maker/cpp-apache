#!/usr/bin/env bash
# Builds the benchmark toolchain on Linux (WSL or a load-generator host):
# h2load with HTTP/3 (nghttp2 + ngtcp2 + nghttp3) and nginx with
# http_v3_module, both on the AWS-LC that cpp-quiche uses, so the TLS
# library is not a variable. Versions are pinned; installs under $PREFIX
# (default ~/ca-bench) and never touches a system nginx.
#
#   tools/bench/setup.sh
set -euo pipefail

PREFIX=${PREFIX:-$HOME/ca-bench}
AWSLC_SRC=${AWSLC_SRC:-$HOME/ca-linux/cpp-quiche/third_party/aws-lc}  # tools/linux_build.sh copies it
NGHTTP3=v1.19.0
NGTCP2=v1.26.0
NGHTTP2=v1.71.0
NGINX=1.31.10
export CC=${CC:-gcc-14} CXX=${CXX:-g++-14}
JOBS=$(nproc)

sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq autoconf automake libtool pkg-config git \
  libev-dev libc-ares-dev zlib1g-dev libpcre2-dev >/dev/null

mkdir -p "$PREFIX/src"
cd "$PREFIX/src"
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig"
SSL_CFLAGS="-I$PREFIX/aws-lc/include"
SSL_LIBS="-L$PREFIX/aws-lc/lib -lssl -lcrypto -lpthread"

if [[ ! -f "$PREFIX/aws-lc/lib/libssl.a" ]]; then
  echo "== aws-lc"
  cmake -S "$AWSLC_SRC" -B aws-lc-build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
    -DBUILD_TOOL=OFF -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DDISABLE_GO=ON -DDISABLE_PERL=ON \
    -DCMAKE_INSTALL_PREFIX="$PREFIX/aws-lc" -DCMAKE_INSTALL_LIBDIR=lib >/dev/null
  cmake --build aws-lc-build --target install >/dev/null
fi

fetch() {  # repo tag dir
  [[ -d "$3" ]] || git clone -q --depth 1 --recursive --shallow-submodules -b "$2" "https://github.com/$1" "$3"
}

if [[ ! -f "$PREFIX/lib/libnghttp3.so" ]]; then
  echo "== nghttp3 $NGHTTP3"
  fetch ngtcp2/nghttp3 "$NGHTTP3" nghttp3
  (cd nghttp3 && autoreconf -i >/dev/null 2>&1 && ./configure -q --prefix="$PREFIX" --enable-lib-only >/dev/null &&
    make -s -j"$JOBS" >/dev/null && make -s install >/dev/null)
fi

if [[ ! -f "$PREFIX/lib/libngtcp2.so" ]]; then
  echo "== ngtcp2 $NGTCP2"
  fetch ngtcp2/ngtcp2 "$NGTCP2" ngtcp2
  (cd ngtcp2 && autoreconf -i >/dev/null 2>&1 &&
    ./configure -q --prefix="$PREFIX" --enable-lib-only --with-boringssl \
      BORINGSSL_CFLAGS="$SSL_CFLAGS" BORINGSSL_LIBS="$SSL_LIBS" >/dev/null &&
    make -s -j"$JOBS" >/dev/null && make -s install >/dev/null)
fi

if [[ ! -x "$PREFIX/bin/h2load" ]]; then
  echo "== nghttp2 $NGHTTP2 (h2load)"
  fetch nghttp2/nghttp2 "$NGHTTP2" nghttp2
  (cd nghttp2 && autoreconf -i >/dev/null 2>&1 &&
    ./configure -q --prefix="$PREFIX" --enable-app --enable-http3 --disable-python-bindings \
      --with-libngtcp2 --with-libnghttp3 OPENSSL_CFLAGS="$SSL_CFLAGS" OPENSSL_LIBS="$SSL_LIBS" \
      LDFLAGS="-Wl,-rpath,$PREFIX/lib" >/dev/null &&
    make -s -j"$JOBS" >/dev/null && make -s install >/dev/null)
fi

if [[ ! -x "$PREFIX/nginx/sbin/nginx" ]]; then
  echo "== nginx $NGINX"
  [[ -d "nginx-$NGINX" ]] || curl -fsSL "https://nginx.org/download/nginx-$NGINX.tar.gz" | tar -xz
  (cd "nginx-$NGINX" &&
    ./configure --prefix="$PREFIX/nginx" --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
      --with-threads --with-file-aio --with-cc-opt="$SSL_CFLAGS -O2" \
      --with-ld-opt="-L$PREFIX/aws-lc/lib -lstdc++ -lpthread" >/dev/null &&
    make -s -j"$JOBS" >/dev/null && make -s install >/dev/null)
fi

"$PREFIX/bin/h2load" --version | head -1
"$PREFIX/nginx/sbin/nginx" -V 2>&1 | head -2
"$PREFIX/nginx/sbin/nginx" -V 2>&1 | grep -o http_v3_module | head -1
