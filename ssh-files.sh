#!/bin/sh
# Gets `ssh` and `ssh-keygen` of Debian for an image without a package manager: ./ssh-files.sh ARCHITECTURE FOLDER
# It unpacks and runs nothing of them, so it works for another architecture too.
set -eu
arch=$1 out=$2 all=/tmp/all
case $arch in amd64) lib=x86_64-linux-gnu ;; arm64) lib=aarch64-linux-gnu ;; *) echo "no support for $arch" >&2; exit 1 ;; esac
dpkg --add-architecture "$arch"
apt-get update -qq
apt-get install -y -qq --no-install-recommends binutils-multiarch > /dev/null
mkdir -p "$all" "$out/usr/bin" "$out/usr/lib/$lib" "$out/usr/share/doc" "$out/etc" "$out/run/nedry-keeper"
cd /tmp
# It and every library that it may need, for that architecture. Which ones it does need is below.
packages=$(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances "openssh-client:$arch" \
  | sed -n 's/^\(z\{0,1\}lib[^ :]*\)\(:.*\)\{0,1\}$/\1/p' | grep -v -e '-common$' | sort -u | sed "s/$/:$arch/")
# shellcheck disable=SC2086 # one word for each package
apt-get download -qq "openssh-client:$arch" $packages
for deb in ./*.deb; do dpkg-deb -x "$deb" "$all"; done
# The libraries of the base image: they have to be its own.
base='libc.so.6 libm.so.6 libresolv.so.2 ld-linux-aarch64.so.1 ld-linux-x86-64.so.2'
take() {
  cp "$1" "$2"
  for need in $(objdump -p "$1" | awk '$1 == "NEEDED" { print $2 }'); do
    case " $base " in *" $need "*) continue ;; esac
    [ ! -e "$out/usr/lib/$lib/$need" ] || continue
    from=$(find "$all" -name "$need" | head -1)
    [ -n "$from" ] || { echo "$need is missing" >&2; exit 1; }
    take "$(readlink -f "$from")" "$out/usr/lib/$lib/$need"
  done
}
for program in ssh ssh-keygen; do take "$all/usr/bin/$program" "$out/usr/bin/$program"; done
for deb in ./*.deb; do
  name=$(dpkg-deb -f "$deb" Package)
  if dpkg-deb -c "$deb" | awk '{ print $6 }' | sed 's#.*/##' | grep -qxF "$(find "$out/usr" -type f ! -name copyright -printf '%f\n')"; then
    mkdir -p "$out/usr/share/doc/$name"
    cp -L "$all/usr/share/doc/$name/copyright" "$out/usr/share/doc/$name/"
  fi
done
# `ssh` does not start for a user without a name. The keeper has its own, so that the hub cannot read its files.
printf 'root:x:0:0:root:/root:/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\nnonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin\nkeeper:x:65533:65533:keeper:/nonexistent:/sbin/nologin\n' > "$out/etc/passwd"
chown 65533:65533 "$out/run/nedry-keeper"
