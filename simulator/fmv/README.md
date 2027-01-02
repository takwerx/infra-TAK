# Synthetic FMV (ops #2463)

Makes a training video from a Simulator scenario: the flight, the picture and the MISB ST 0601 metadata
come from one timeline. Every frame says SIMULATED, and so does every metadata packet.

    cd simulator
    python3 -m fmv.make --fictional /tmp/pack                       # a made-up place, no internet
    python3 -m fmv.make --scenario scenarios/drone-patrol.json --unit uas1 --pack /tmp/pack --out OUT

`OUT/sim-uas1.ts` is H.264 with a KLV track, `.jpg` is the first frame, `.json` says what it is.
Put the `.ts` and the `.json` in `scenarios/fmv/` and name it in the scenario to play it as a live feed in a loop:

    "video": {"stream": "uas1", "asset": "sim-uas1"}

| File | Job |
|---|---|
| `klv.py` | ST 0601 encoder |
| `tsmux.py` | adds the KLV track to the video |
| `ao.py` | map packs: one picture, one height grid, a manifest with source, license and date |
| `pose.py` | the engine's own flight, and where the camera's rays meet the ground |
| `render.py`, `page/` | CesiumJS in a headless Chromium on the CPU, one picture for each frame |
| `make.py` | the command |

Good to know
- The picture and the metadata agree within 2 m (center and corners; test
  `test_the_picture_shows_the_place_the_metadata_names`, which needs a browser and is skipped in CI).
- Playout uses SRT. ffmpeg cannot send KLV over RTSP. It needs MediaMTX on the same box; Video
  Restreamer keeps the test picture.
- Do not copy these files with ffmpeg 6.1.1 (Ubuntu 24.04): it cuts the KLV key.
- `hae_m` counts from the ground at the center (`--height hae` turns that off).
- While the video plays, the marker on the map follows it: place, height, heading and camera direction come from the
  `track` in the `.json`, at the video's own time. So they stay together when the video loops, and when the scenario
  restarts, pauses or runs at another tempo. The marker moves by itself for the first 5 seconds, when the `.json` has
  no `track` (an older video), when the run has another center or unit, and after a director command that moves the unit.
- A render uses the CPU for a long time, so it goes last: `make.py` asks Linux for the idle CPU policy, and the console
  starts the container with the smallest CPU share and as the first process to end when memory runs out.
- A looped video repeats its times.
- A camera with a fixed place (`static`) looks in a random direction. The marker shows the direction of the video.

From the console: TAK Simulator page, card "Synthetic drone video" (`modules/simulator_fmv.py`). The maps are in
`~/map-packs` (`modules/map_packs.py`), and the 3D viewer of the Cesium page uses the same ones, with the same ground
(`page/ground.js`) and the same CesiumJS (`get_cesium.py`). `usgs.py` downloads a map from USGS (NAIP pictures and 3DEP
heights, United States only). Its server is often busy, so a map can take a few minutes.
