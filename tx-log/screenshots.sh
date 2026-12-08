#!/bin/bash
# Screenshot every transaction card that is new or changed, and bring the PNGs into tx-log/screenshots/.
#
#   tx-log/screenshots.sh          (from any folder; run it after build_log.py)
#
# 1. render_cards.py draws every card (tx-log/cards/, git-ignored) and lists in cards/pending.json the ones whose
#    screenshot is missing or was taken from a different card. Nothing pending: done.
# 2. The pending cards and shoot_cards.cjs go to the render host, a machine with headless Chrome, node and (for the
#    compression) python3 with Pillow. Chrome photographs each card full height, on the CPU, without network.
# 3. The PNGs are quantized there to at most 128 colours (libimagequant, no dithering; Pillow's median cut where
#    libimagequant is missing) and saved at zlib level 9: about 3x smaller, and the text, colours and edges stay as
#    Chrome drew them.
# 4. They come back, render_cards.py --record files them under tx-log/screenshots/<run>/ and updates manifest.json
#    and the gallery (screenshots/README.md).
#
# The render host is not named in this public repository. tx-log/screenshots.local (git-ignored) names it:
#   RENDER_SSH=user@host                    the ssh target
#   RENDER_CHROME='$HOME/path/to/chrome'    the Chrome binary there (the remote shell expands it)
#   RENDER_PASS_FILE=/path/to/file          optional: log in with the password in this file (sshpass -f), not a key
#   RENDER_DIR=tx-cards                     optional: the work folder under the remote home (default tx-cards)
# On the host this script touches only RENDER_DIR/job and the browser it starts there (found by its profile path),
# and removes both when it ends, whether it succeeded or not.
set -euo pipefail
LOG=$(cd "$(dirname "$0")" && pwd)
[ -f "$LOG/screenshots.local" ] && . "$LOG/screenshots.local"
: "${RENDER_SSH:?no render host: set RENDER_SSH in tx-log/screenshots.local}"
: "${RENDER_CHROME:?set RENDER_CHROME (the Chrome binary on the render host) in tx-log/screenshots.local}"
DIR=${RENDER_DIR:-tx-cards}
case "$DIR" in ''|/*|*..*|*' '*) echo "RENDER_DIR must be a plain folder under the remote home" >&2; exit 2 ;; esac
JOB=$DIR/job
if [ -n "${RENDER_PASS_FILE:-}" ]; then
  SSH=(sshpass -f "$RENDER_PASS_FILE" ssh -o PreferredAuthentications=password)
else
  SSH=(ssh)
fi
SSH+=(-o ConnectTimeout=10 -o ServerAliveInterval=30 "$RENDER_SSH")

python3 -I "$LOG/render_cards.py"
read -r N W S < <(python3 -I -c 'import json,sys; p=json.load(open(sys.argv[1]))
print(len(p["pending"]), p["shot"]["viewport_css_px"], p["shot"]["device_scale_factor"])' "$LOG/cards/pending.json")
if [ "$N" = 0 ]; then echo "screenshots: all up to date"; exit 0; fi
echo "screenshots: $N card(s) to shoot"

# This script's own leftovers only: its browser, found by the profile folder in its command line (the [j] keeps
# pgrep from matching the remote shell that runs pgrep), and its job folder.
PAT="$DIR/[j]ob/profile"
cleanup() {
  "${SSH[@]}" "pids=\$(pgrep -f -- '$PAT' || true); [ -z \"\$pids\" ] || kill -9 \$pids; rm -rf ~/'$JOB'" || true
}
cleanup
trap cleanup EXIT

LIST=$LOG/cards/pending.lst
python3 -I -c 'import json,sys
for p in json.load(open(sys.argv[1]))["pending"]: print("cards/" + p["name"] + ".html")' "$LOG/cards/pending.json" > "$LIST"
tar -C "$LOG" -cf - shoot_cards.cjs -T "$LIST" | "${SSH[@]}" "mkdir -p ~/'$JOB' && tar -xf - -C ~/'$JOB'"
"${SSH[@]}" "cd ~/'$JOB' && CHROME=$RENDER_CHROME timeout 1500 node shoot_cards.cjs cards out $W $S" \
  || echo "screenshots: some cards failed (listed above); the rest are kept" >&2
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
        except ValueError:                       # Pillow built without libimagequant
            q = im.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
        q.save(p, optimize=True)
        after += os.path.getsize(p)
        n += 1
print(f"compressed {n} PNGs: {before / 1e6:.1f} MB -> {after / 1e6:.1f} MB")
PY
rm -rf "$LOG/cards/shots" && mkdir -p "$LOG/cards/shots"
"${SSH[@]}" "tar -cf - -C ~/'$JOB'/out ." | tar -xf - -C "$LOG/cards/shots"
python3 -I "$LOG/render_cards.py" --record "$LOG/cards/shots"
rm -rf "$LOG/cards/shots" "$LIST"
