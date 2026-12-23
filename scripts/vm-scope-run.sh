#!/usr/bin/env bash
# Runs ON dva-docker: launch a throwaway caido-cli (guest) and drive the
# scope-dropdown rescan rig through the real UI, then shut caido down.
# host-a.test / host-b.test must resolve to 127.0.0.1 (added to /etc/hosts).
set -u
grep -q host-a.test /etc/hosts || \
  echo "127.0.0.1 host-a.test host-b.test" | sudo tee -a /etc/hosts >/dev/null
pkill -f caido-cli 2>/dev/null
sleep 2
rm -rf ~/rummage-scope-data
~/caido-cli --no-open --no-sync --allow-guests -l 127.0.0.1:8060 \
  --data-path ~/rummage-scope-data >~/rummage-scope-caido.log 2>&1 &
CAIDO_PID=$!
echo "caido pid $CAIDO_PID; booting…"
sleep 14
cp ~/rummage-rig/vm-scope-ui-rig.mjs ~/ts-pics/vm-scope-ui-rig.mjs
cd ~/ts-pics
rm -rf .rummage-profile
ZIP=/home/debian/rummage-rig/plugin_package.zip OUT=~/rummage-rig/out \
  CAIDO=http://127.0.0.1:8060 xvfb-run -a node vm-scope-ui-rig.mjs
RC=$?
kill "$CAIDO_PID" 2>/dev/null
exit $RC
