# Third-party assets in `static/logos/`

## `tak-client-skittle.png`

Derived from **`atak/ATAK/app/src/main/assets/icons/roles/team.png`** in
[TAK-Product-Center/atak-civ](https://github.com/TAK-Product-Center/atak-civ),
licensed **GPL-3.0**.

infra-TAK is licensed AGPL-3.0. AGPLv3 §13 expressly permits combining with GPLv3
work, so incorporating this asset is compatible; this file is the attribution that
compatibility requires.

**Modification:** the upstream asset is an untinted 8-bit grayscale+alpha mask, which
ATAK colors with the user's team color at runtime. We multiplied it by **Cyan** —
ATAK's own default team color (`call_sign_preference.xml`, `locationTeam`
`android:defaultValue="Cyan"`) — and re-encoded it as 8-bit RGBA. The alpha channel
and the luminance structure (outline ring, figure silhouette) are unchanged.

## `wazuh-threat-intelligence.svg` and `wazuh-server-memory-alt.svg`

The **`threat_intelligence`** (Wazuh agent) and **`memory_alt`** (Wazuh server) icons from
Google's [Material Symbols](https://fonts.google.com/icons) (Outlined, weight 400), licensed
**Apache-2.0**. Only the fill colour was added (`#3b82f6`, the console accent). They are the
icons AJ picked for the two Wazuh modules (ops #1421, Dec 9, 2026).

## `traccar-icon.svg`

The **Traccar** icon from [homarr-labs/dashboard-icons](https://github.com/homarr-labs/dashboard-icons)
(`svg/traccar.svg`, shown at https://dashboardicons.com/icons/traccar), licensed **Apache-2.0**.
Copied unchanged. AJ picked it for the Traccar page and the sidebar (ops #115, Dec 14, 2026).

## `traccar-wordmark.svg`

The "Traccar" lettering from [traccar/traccar-web](https://github.com/traccar/traccar-web)
(`src/resources/images/logo.svg`, the `logotext` group), licensed **Apache-2.0**.
**Modification:** only the lettering paths are kept and the viewBox is cropped to them. The
console uses the file as a CSS mask, so the lettering takes the theme text colour. AJ asked
for Traccar's own font (ops #115, Dec 14, 2026).

## `meshrelay-logo.png`

The MeshRelay logo: a 128 px copy of `web/logo.png` from
[RyanR3/MeshRelayServer](https://github.com/RyanR3/MeshRelayServer), supplied by the
MeshRelay author for the MeshRelay module tile, sidebar link and page header.

## `uaslog-logo.png`

The TAK UAS Log icon: an unmodified copy of `src/assets/icon-small.png` from
[cfd2474/TAK_UAS_Log](https://github.com/cfd2474/TAK_UAS_Log), licensed **AGPL-3.0**.
