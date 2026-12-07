#!/bin/sh
# Builds an iOS app that takes Patchline bytecode patches. Run on a Mac.
#
# NOT YET RUN ON A MAC. Each step is what the Android build that is tested
# does (internal/bytecode/android.go), translated to how Flutter builds iOS.
# Expect to fix details the first time; see docs/ios.md.
#
#   PATCHLINE_FLUTTER=~/flutter-master tools/ios-build.sh APP_DIR HOST_DIR \
#       [--define K=V ...] [-- extra `flutter build ipa` arguments]
#
# APP_DIR   the Flutter app
# HOST_DIR  where to write the host files; keep them with the release, every
#           patch for this build is compiled against them
#
# Needs: Xcode, a Flutter checkout on the master channel in PATCHLINE_FLUTTER
# (interpreter engines are published for master only), and the patchline CLI
# on PATH.
set -eu

[ $# -ge 2 ] || { sed -n '2,17p' "$0"; exit 2; }
app=$(cd "$1" && pwd); shift
mkdir -p "$1"; host=$(cd "$1" && pwd); shift
flutter_root=${PATCHLINE_FLUTTER:?set PATCHLINE_FLUTTER to a Flutter master checkout}
flutter="$flutter_root/bin/flutter"

host_args=""
build_args=""
while [ $# -gt 0 ]; do
  case "$1" in
    --define) host_args="$host_args -define $2"; build_args="$build_args --dart-define=$2"; shift 2 ;;
    --) shift; break ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

# 1. Put the interpreter engine where Flutter keeps the iOS release engine.
#    The stock one is kept beside it; `flutter precache --ios --force` also
#    brings it back.
"$flutter" precache --ios
engine=$(cat "$flutter_root/bin/cache/engine.stamp")
dir="$flutter_root/bin/cache/artifacts/engine/ios-release"
if [ ! -f "$dir/.patchline-ddm-$engine" ]; then
  tmp=$(mktemp -d)
  curl -fL -o "$tmp/artifacts.zip" \
    "https://storage.googleapis.com/flutter_infra_release/flutter/$engine/ios-release-ddm/artifacts.zip"
  unzip -q "$tmp/artifacts.zip" -d "$tmp/ddm"
  [ -d "$dir.stock" ] || cp -R "$dir" "$dir.stock"
  rm -rf "$dir/Flutter.xcframework" "$dir/gen_snapshot_arm64"
  cp -R "$tmp/ddm/Flutter.xcframework" "$dir/"
  cp "$tmp/ddm/gen_snapshot_arm64" "$dir/"
  chmod +x "$dir/gen_snapshot_arm64"
  # Downloaded binaries are quarantined; the build must be able to run this.
  xattr -dr com.apple.quarantine "$dir" 2>/dev/null || true
  touch "$dir/.patchline-ddm-$engine"
  rm -rf "$tmp"
fi

# 2. The host: the list of everything a patch may use, and the kernel
#    patches are compiled against.
# shellcheck disable=SC2086
patchline bytecode host -source "$app" -out "$host" -flutter "$flutter_root" $host_args

# 3. The app itself, compiled with that list so nothing on it is removed as
#    unused.
cd "$app"
# shellcheck disable=SC2086
"$flutter" build ipa --release $build_args \
  "--extra-front-end-options=--dynamic-interface=$host/interface.yaml" "$@"

cat <<EOF

Built. Next:
  patchline release create -app APP_ID -platform ios -bytecode-host "$host"
and for each patch, from the changed source:
  patchline bytecode module -source "$app" -host "$host" -out patch.bytecode
  patchline patch push -app APP_ID -platform ios -version VERSION -bytecode patch.bytecode -key patchline_private.key
EOF
