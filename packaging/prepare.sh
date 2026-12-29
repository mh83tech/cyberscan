#!/bin/sh
# Runs inside the app: copy the tool somewhere stable, then open it in Terminal.
set -eu
umask 077
here=$(cd "$(dirname "$0")" && pwd)
home="${CLOAKWATCH_HOME:-$HOME/.cloakwatch}"
mkdir -p "$home"
rm -rf "$home/start"
mkdir "$home/start"
cp -R "$here/cloakwatch" "$here/run" "$home/start/"
cat > "$home/start/start.command" <<'EOF'
#!/bin/sh
cd "$(dirname "$0")" || exit 1
if ! /usr/bin/xcode-select -p >/dev/null 2>&1; then
  echo "This needs Apple's free command line tools. Approve the install window, then open the app again."
  /usr/bin/xcode-select --install
  exit 1
fi
./run start
printf '\nDone. You can close this window.\n'
EOF
chmod 700 "$home/start/start.command" "$home/start/run"
[ "${CLOAKWATCH_NO_OPEN:-}" = 1 ] || /usr/bin/open -a Terminal "$home/start/start.command"
