#!/bin/bash
# Screenshot the live block-explorer page of every transaction of a public-network run (the AlphaNet drill) that
# reached a validated ledger, and file the PNGs beside the transactions' cards in tx-log/screenshots/<run>/.
#
#   tx-log/explorer_shots.sh       (after build_log.py, the same day as the run: AlphaNet keeps about a day of history)
#
# 1. render_cards.py --explorer-jobs lists the validated rows of such a run whose page has no screenshot yet, with the
#    explorer URL the run's record names (https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/<ID>).
# 2. shoot_explorer.cjs and the list go to the render host (tx-log/screenshots.local, as for screenshots.sh). There one
#    headless browser opens each page with the network on, rendering in software (no GPU), closes the site's cookie
#    notice, waits until the page's text shows the transaction's ID and result and no spinner is left, and photographs
#    it full height. It is the host's Firefox, driven through geckodriver on 127.0.0.1: the host's Chrome, which
#    screenshots.sh uses for the lab's own cards over file://, cannot load any http(s) page.
# 3. The PNGs are quantized as the cards are, come back, and render_cards.py --record-explorer files the ones that
#    loaded (a page still loading, or without the ID, is not kept) and lists them in manifest.json and the gallery.
# On the host this script touches only RENDER_DIR/explorer-job and the geckodriver it starts there (on its own port)
# with that driver's Firefox (its child processes), all killed by PID, and removes the folder when it ends;
# RENDER_DIR itself goes too once it is empty. screenshots.local may set RENDER_GECKODRIVER (default: the Firefox snap's
# /snap/bin/firefox.geckodriver) and RENDER_GECKO_PORT (default 4475).
set -euo pipefail
LOG=$(cd "$(dirname "$0")" && pwd)
[ -f "$LOG/screenshots.local" ] && . "$LOG/screenshots.local"
: "${RENDER_SSH:?no render host: set RENDER_SSH in tx-log/screenshots.local}"
GECKO=${RENDER_GECKODRIVER:-/snap/bin/firefox.geckodriver}
PORT=${RENDER_GECKO_PORT:-4475}
case "$PORT" in *[!0-9]*|'') echo "RENDER_GECKO_PORT must be a number" >&2; exit 2 ;; esac
DIR=${RENDER_DIR:-tx-cards}
case "$DIR" in ''|/*|*..*|*' '*) echo "RENDER_DIR must be a plain folder under the remote home" >&2; exit 2 ;; esac
JOB=$DIR/explorer-job
if [ -n "${RENDER_PASS_FILE:-}" ]; then
  SSH=(sshpass -f "$RENDER_PASS_FILE" ssh -o PreferredAuthentications=password)
else
  SSH=(ssh)
fi
SSH+=(-o ConnectTimeout=10 -o ServerAliveInterval=30 "$RENDER_SSH")

mkdir -p "$LOG/cards"
python3 -I "$LOG/render_cards.py" --explorer-jobs "$LOG/cards/explorer-jobs.json"
N=$(python3 -I -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$LOG/cards/explorer-jobs.json")
if [ "$N" = 0 ]; then echo "explorer: nothing to shoot"; exit 0; fi

# This script's own geckodriver (found by its port; the [-] keeps pgrep from matching the shell that runs it) and every
# process under it (its Firefox), killed by PID.
PAT="[-]-port $PORT"
cleanup() {
  "${SSH[@]}" "tree() { for c in \$(pgrep -P \$1); do tree \$c; done; echo \$1; }; for g in \$(pgrep -f -- '$PAT' || true); do kill -9 \$(tree \$g) 2>/dev/null; done; rm -rf ~/'$JOB'; rmdir ~/'$DIR' 2>/dev/null || true" || true
}
cleanup
trap cleanup EXIT

tar -C "$LOG" -cf - shoot_explorer.cjs -C "$LOG/cards" explorer-jobs.json \
  | "${SSH[@]}" "mkdir -p ~/'$JOB' && tar -xf - -C ~/'$JOB'"
"${SSH[@]}" "cd ~/'$JOB' && GECKODRIVER='$GECKO' timeout 1500 node shoot_explorer.cjs explorer-jobs.json out $PORT" \
  || echo "explorer: some pages did not load (listed above); render_cards.py keeps only the loaded ones" >&2
"${SSH[@]}" "cd ~/'$JOB' && python3 - out" <<'PY'
import os, sys
try:
    from PIL import Image
except ImportError:
    print("no Pillow on the render host: PNGs kept as Chrome wrote them")
    sys.exit(0)
method = getattr(Image.Quantize, "LIBIMAGEQUANT", Image.Quantize.MEDIANCUT)
before = after = n = 0
for dp, _, fs in os.walk(sys.argv[1]):
    for f in fs:
        if not f.endswith(".png"):
            continue
        p = os.path.join(dp, f)
        before += os.path.getsize(p)
        im = Image.open(p).convert("RGB")
        try:
            q = im.quantize(colors=128, method=method, dither=Image.Dither.NONE)
        except ValueError:
            q = im.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
        q.save(p, optimize=True)
        after += os.path.getsize(p)
        n += 1
print(f"compressed {n} PNGs: {before / 1e6:.1f} MB -> {after / 1e6:.1f} MB")
PY
rm -rf "$LOG/cards/explorer-shots" && mkdir -p "$LOG/cards/explorer-shots"
"${SSH[@]}" "tar -cf - -C ~/'$JOB'/out ." | tar -xf - -C "$LOG/cards/explorer-shots"
python3 -I "$LOG/render_cards.py" --record-explorer "$LOG/cards/explorer-shots"
