#!/usr/bin/env bash
# Runs ON dva-docker: launch caido-cli on an authenticated data dir, run the
# Rummage e2e rig against it, then shut caido down. One session = caido stays up.
set -u
pkill -f caido-cli 2>/dev/null
sleep 2
rm -rf ~/rummage-caido-data2
cp -r ~/ts-rig-data ~/rummage-caido-data2
rm -rf ~/rummage-caido-data2/plugins/* 2>/dev/null
~/caido-cli --no-open --no-sync -l 127.0.0.1:8060 --data-path ~/rummage-caido-data2 \
  >~/rummage-caido.log 2>&1 &
CAIDO_PID=$!
echo "caido pid $CAIDO_PID; booting…"
sleep 14
cd ~/rummage-rig
ZIP=/home/debian/rummage-rig/plugin_package.zip node vm-caido-rig.mjs
RC=$?
kill "$CAIDO_PID" 2>/dev/null
exit $RC
