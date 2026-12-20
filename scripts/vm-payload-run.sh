#!/usr/bin/env bash
# Runs ON dva-docker: one caido-cli for the whole run, drive the payload rig
# from ts-pics (caido-pictures + chromium), then shut caido down.
set -u
pkill -f caido-cli 2>/dev/null
sleep 3
rm -rf ~/rummage-caido-data2
cp -r ~/ts-rig-data ~/rummage-caido-data2
rm -rf ~/rummage-caido-data2/plugins/* 2>/dev/null
~/caido-cli --no-open --no-sync --allow-guests -l 127.0.0.1:8060 \
  --data-path ~/rummage-caido-data2 </dev/null >~/rummage-caido.log 2>&1 &
CAIDO_PID=$!
echo "caido pid $CAIDO_PID; booting…"
sleep 16
cp ~/rummage-rig/vm-payload-rig.mjs ~/ts-pics/vm-payload-rig.mjs
cd ~/ts-pics
rm -rf .rummage-profile
OUT=~/rummage-rig/out CAIDO=http://127.0.0.1:8060 xvfb-run -a node vm-payload-rig.mjs
RC=$?
kill "$CAIDO_PID" 2>/dev/null
exit $RC
