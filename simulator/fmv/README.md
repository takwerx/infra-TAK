# Synthetic FMV (ops #2463)

Makes a training video from a Simulator scenario: the flight, the picture and the MISB ST 0601 metadata
come from one timeline. Every frame says SIMULATED, and so does every metadata packet.

    cd simulator
    python3 -m fmv.make --fictional /tmp/pack                       # a made-up place, no internet
    python3 -m fmv.make --scenario scenarios/drone-patrol.json --unit uas1 --pack /tmp/pack --out OUT

`OUT/sim-uas1.ts` is H.264 with a KLV track, `.jpg` is the first frame, `.json` says what it is.
Put the `.ts` in `scenarios/fmv/` and name it in the scenario to play it as a live feed in a loop:

    "video": {"stream": "uas1", "asset": "sim-uas1"}

| File | Job |
|---|---|
| `klv.py` | ST 0601 encoder |
| `tsmux.py` | adds the KLV track to the video |
| `ao.py` | map packs: one picture, one height grid, a manifest with source and license |
| `pose.py` | the engine's own flight, and where the camera's rays meet the ground |
| `render.py`, `page/` | CesiumJS in a headless Chromium on the CPU, one picture for each frame |
| `make.py` | the command |

Good to know
- The picture and the metadata agree within 2 m (center and corners; test
  `test_the_picture_shows_the_place_the_metadata_names`, which needs a browser and is skipped in CI).
- Playout uses SRT. ffmpeg cannot send KLV over RTSP. It needs MediaMTX on the same box; Video
  Restreamer keeps the test picture.
- Do not copy these files with ffmpeg 6.1.1 (Ubuntu 24.04): it cuts the KLV key.
- `hae_m` counts from the ground at the center (`--height hae` turns that off). The map marker still
  shows `hae_m` as written, so its height differs from the height in the video.
- A looped video repeats its times, and after the first lap the marker and the picture can drift apart.
- A camera with a fixed place (`static`) looks in a random direction in the engine and here.

From the console: TAK Simulator page, card "Synthetic drone video" (`modules/simulator_fmv.py`). `usgs.py` downloads a map
from USGS (NAIP pictures and 3DEP heights, United States only). It was written from the documentation and tested with
hand-made answers: the first real download still has to be checked.
