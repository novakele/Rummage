#!/usr/bin/env bash
# Runs ON dva-docker: one caido-cli for the whole shoot — install+seed (rig),
# then capture Rummage README stills with the caido-pictures engine.
set -u
pkill -f caido-cli 2>/dev/null
sleep 2
rm -rf ~/rummage-caido-data2
cp -r ~/ts-rig-data ~/rummage-caido-data2
rm -rf ~/rummage-caido-data2/plugins/* 2>/dev/null
~/caido-cli --no-open --no-sync --allow-guests -l 127.0.0.1:8060 \
  --data-path ~/rummage-caido-data2 >~/rummage-caido.log 2>&1 &
CAIDO_PID=$!
echo "caido pid $CAIDO_PID; booting…"
sleep 14
cd ~/rummage-rig
ZIP=/home/debian/rummage-rig/plugin_package.zip node vm-caido-rig.mjs || { kill "$CAIDO_PID"; exit 1; }
# Shoot from ts-pics (has caido-pictures + chromium installed).
cp ~/rummage-rig/rummage-pics.mjs ~/ts-pics/rummage-pics.mjs
cd ~/ts-pics
rm -rf .rummage-profile
OUT=~/rummage-rig/out CAIDO=http://127.0.0.1:8060 xvfb-run -a node rummage-pics.mjs
RC=$?
kill "$CAIDO_PID" 2>/dev/null
exit $RC
