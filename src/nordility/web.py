from __future__ import annotations

import argparse
import html
import json
import logging
import os
import re
import socketserver
import stat
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .client import (
    DEFAULT_KEEPASS_ENTRY,
    DEFAULT_KEEPASS_PROFILE,
    DEFAULT_WIREGUARD_FWMARK,
    DEFAULT_WIREGUARD_INTERFACES,
    DEFAULT_WIREGUARD_IP_RULE_PRIORITY,
    FULL_GROUPS,
    GROUPS_BY_SPEED,
    CommandResult,
    ConfigurationError,
    NordilityError,
    NordVPNClient,
    WireGuardRestoreSummary,
    _user_managed_wireguard_interfaces,
    restore_wireguard_after_nordvpn,
)
from .leaflet_assets import LEAFLET_CSS, LEAFLET_JS
from .portfolio_assets import CHROME_JS, THEME_CSS, THEME_JS

LOGGER = logging.getLogger("nordility.web")

DEFAULT_WEB_HOST = "127.0.0.1"
DEFAULT_WEB_PORT = 5300
DEFAULT_WEB_SOCKET_MODE = 0o660
MAX_REQUEST_BODY_BYTES = 64 * 1024
_PUBLIC_INFO_TTL = 60.0
_PUBLIC_INFO_URL = "https://ipinfo.io/json"
DEFAULT_TILE_URL = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
DEFAULT_TILE_ATTRIBUTION = "&copy; OpenStreetMap contributors"
_ESRI_CANVAS_ATTRIBUTION = (
    "Esri, HERE, Garmin, &copy; OpenStreetMap contributors, and the GIS user community"
)
# Selectable map styles. Every entry is a keyless public tile service; the viewer's browser
# contacts only the provider of the style it is showing (and only its origin is in the CSP).
MAP_BASES: tuple[dict[str, Any], ...] = (
    {
        "id": "osm",
        "label": "OpenStreetMap",
        "url": DEFAULT_TILE_URL,
        "attribution": DEFAULT_TILE_ATTRIBUTION,
    },
    {
        "id": "light",
        "label": "Light",
        "url": "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Light_Gray_Base/MapServer/tile/{z}/{y}/{x}",
        "attribution": _ESRI_CANVAS_ATTRIBUTION,
    },
    {
        "id": "dark",
        "label": "Dark",
        "url": "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}",
        "attribution": _ESRI_CANVAS_ATTRIBUTION,
    },
    {
        "id": "satellite",
        "label": "Satellite",
        "url": "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}",
        "attribution": "Imagery &copy; Esri, Maxar, Earthstar Geographics",
    },
    {
        "id": "terrain",
        "label": "Terrain",
        "url": "https://{s}.tile.opentopomap.org/{z}/{x}/{y}.png",
        "attribution": "&copy; OpenStreetMap contributors, SRTM | &copy; OpenTopoMap (CC-BY-SA)",
        "options": {"subdomains": "abc", "maxNativeZoom": 17},
    },
)
# Transparent layers drawn over the selected style.
MAP_OVERLAYS: tuple[dict[str, Any], ...] = (
    {
        "id": "transit",
        "label": "Rail transit",
        "url": "https://{s}.tiles.openrailwaymap.org/standard/{z}/{x}/{y}.png",
        "attribution": "&copy; OpenRailwayMap, &copy; OpenStreetMap contributors",
        "options": {"subdomains": "abc"},
    },
)


def _coordinate(value: object, *, minimum: float, maximum: float) -> float | None:
    try:
        coordinate = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return coordinate if minimum <= coordinate <= maximum else None


def _public_location(data: dict[str, Any]) -> dict[str, Any]:
    """Normalize the subset of IP metadata safe and useful for the map."""
    latitude = _coordinate(data.get("latitude", data.get("lat")), minimum=-90, maximum=90)
    longitude = _coordinate(data.get("longitude", data.get("lon")), minimum=-180, maximum=180)
    if (latitude is None or longitude is None) and isinstance(data.get("loc"), str):
        parts = data["loc"].split(",")
        if len(parts) == 2:
            latitude = _coordinate(parts[0], minimum=-90, maximum=90)
            longitude = _coordinate(parts[1], minimum=-180, maximum=180)
    return {
        key: value
        for key, value in {
            "ip": str(data.get("ip") or data.get("query") or "").strip(),
            "city": str(data.get("city") or "").strip(),
            "region": str(data.get("region") or data.get("regionName") or "").strip(),
            "country": str(data.get("country") or data.get("country_name") or "").strip(),
            "latitude": latitude,
            "longitude": longitude,
        }.items()
        if value not in (None, "")
    }


PORTFOLIO_PREFIX = "/portfolio/"
PORTFOLIO_ASSETS = {
    f"{PORTFOLIO_PREFIX}theme.css": (THEME_CSS, "text/css; charset=utf-8"),
    f"{PORTFOLIO_PREFIX}theme.js": (THEME_JS, "text/javascript; charset=utf-8"),
    f"{PORTFOLIO_PREFIX}chrome.js": (CHROME_JS, "text/javascript; charset=utf-8"),
    # Under the same prefix so the script and style policy needs no extra source.
    f"{PORTFOLIO_PREFIX}leaflet.css": (LEAFLET_CSS, "text/css; charset=utf-8"),
    f"{PORTFOLIO_PREFIX}leaflet.js": (LEAFLET_JS, "text/javascript; charset=utf-8"),
}

INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Nordility</title>
  <link rel="stylesheet" href="/portfolio/theme.css">
  <script src="/portfolio/theme.js"></script>
  <link rel="stylesheet" href="/portfolio/leaflet.css">
  <script src="/portfolio/leaflet.js"></script>
  <script>
    document.addEventListener("DOMContentLoaded", function () {
      fetch("/_portfolio/global", {credentials: "same-origin"})
        .then(function (response) { return response.ok ? response.json() : null; })
        .then(function (data) {
          if (data && window.PortfolioTheme && window.PortfolioTheme.followGlobal) {
            window.PortfolioTheme.followGlobal(data.global);
          }
        })
        .catch(function () {});
    });
  </script>
  <style>
    :root {
      /* Colours come from the portfolio system theme (/portfolio/theme.css). */
      --panel: var(--surface);
      --line: var(--border);
      --primary: var(--accent);
      --primary-text: var(--accent-ink);
      --danger: var(--red);
      --ok: var(--green);
      --shadow: 0 1px 2px rgba(0, 0, 0, 0.2);
      font-family: var(--font, system-ui, -apple-system, "Segoe UI", sans-serif);
      font-size: var(--font-size, 14px);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
    }
    main {
      width: min(90rem, 100%);
      margin: 0 auto;
      padding: 16px;
    }
    header {
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 12px;
      padding: 8px 0 14px;
    }
    h1 {
      margin: 0;
      font-size: 1.25rem;
      letter-spacing: 0;
    }
    .timestamp {
      color: var(--muted);
      font-size: .86rem;
      white-space: nowrap;
    }
    section {
      background: var(--panel);
      border: 1px solid var(--line);
      box-shadow: var(--shadow);
      border-radius: 8px;
      padding: 14px;
      margin: 12px 0;
    }
    h2 {
      margin: 0 0 10px;
      font-size: 1rem;
      letter-spacing: 0;
    }
    .status-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px;
    }
    .metric {
      min-height: 64px;
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 10px;
      overflow: hidden;
    }
    .metric label {
      display: block;
      color: var(--muted);
      font-size: .75rem;
      text-transform: uppercase;
      margin-bottom: 5px;
    }
    .metric div {
      font-size: .98rem;
      overflow-wrap: anywhere;
    }
    .state-connected { color: var(--ok); font-weight: 650; }
    .state-disconnected { color: var(--danger); font-weight: 650; }
    .path-note {
      margin: -4px 0 14px;
      color: var(--muted);
      font-size: .85rem;
    }
    .network-path {
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 24px;
      margin: 0;
      padding: 0;
      list-style: none;
    }
    .network-node {
      position: relative;
      min-width: 0;
      padding: 12px;
      border: 1px solid var(--line);
      border-radius: 8px;
      background: var(--panel);
    }
    .network-node:not(:last-child)::after {
      content: "→";
      position: absolute;
      top: 50%;
      right: -20px;
      color: var(--muted);
      transform: translate(50%, -50%);
    }
    .network-node label {
      display: block;
      margin-bottom: 5px;
      color: var(--muted);
      font-size: .72rem;
      font-weight: 650;
      text-transform: uppercase;
    }
    .network-node div {
      overflow-wrap: anywhere;
      font-weight: 650;
    }
    .network-node small {
      display: block;
      margin-top: 4px;
      color: var(--muted);
      overflow-wrap: anywhere;
    }
    .network-path[data-connected="true"] .network-node:nth-child(4) {
      border-color: var(--ok);
    }
    .network-path[data-connected="true"] .network-node:nth-child(4) div {
      color: var(--ok);
    }
    .map-heading {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 10px;
    }
    .map-heading h2 { margin: 0; }
    .map-tools { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; }
    .map-tools select { width: auto; min-height: 36px; }
    .map-tools label { display: inline-flex; align-items: center; gap: 6px; font-size: .85rem; }
    .map-heading button { width: auto; min-height: 36px; padding: 0 12px; }
    .network-map {
      /* isolate keeps Leaflet's pane z-indexes below the portfolio top bar. */
      isolation: isolate;
      height: 360px;
      border: 1px solid var(--line);
      border-radius: 8px;
      background: color-mix(in srgb, var(--bg) 86%, var(--primary));
    }
    .map-route { stroke: var(--primary); stroke-dasharray: 8 8; }
    .map-node { stroke: var(--panel); fill-opacity: 1; }
    .map-node-source { fill: var(--primary); }
    .map-node-exit { fill: var(--ok); }
    .network-map .leaflet-tooltip {
      background: var(--panel);
      border-color: var(--line);
      color: var(--text);
      font-weight: 650;
    }
    .network-map .leaflet-tooltip-top::before { border-top-color: var(--panel); }
    .network-map .leaflet-tooltip-bottom::before { border-bottom-color: var(--panel); }
    .map-note { margin: 8px 0 0; color: var(--muted); font-size: .82rem; }
    .controls {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px;
    }
    .full { grid-column: 1 / -1; }
    button, select {
      width: 100%;
      min-height: 44px;
      border-radius: 6px;
      border: 1px solid var(--line);
      background: var(--panel);
      color: var(--text);
      font: inherit;
    }
    button {
      font-weight: 650;
      cursor: pointer;
    }
    button.primary {
      background: var(--primary);
      border-color: var(--primary);
      color: var(--primary-text);
    }
    button.danger {
      color: var(--danger);
    }
    button:disabled {
      opacity: .55;
      cursor: wait;
    }
    .row {
      display: flex;
      gap: 10px;
    }
    .row > * { flex: 1; }
    pre {
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      margin: 0;
      color: var(--muted);
      font-size: .86rem;
      line-height: 1.35;
    }
    .message {
      min-height: 24px;
      color: var(--muted);
      overflow-wrap: anywhere;
    }
    @media (max-width: 520px) {
      main { padding: 12px; }
      .status-grid, .controls { grid-template-columns: 1fr; }
      .network-path { grid-template-columns: 1fr; gap: 20px; }
      .network-node:not(:last-child)::after {
        content: "↓";
        top: auto;
        right: 50%;
        bottom: -19px;
        transform: translate(50%, 50%);
      }
      .row { flex-direction: column; }
      .map-heading { align-items: stretch; flex-direction: column; }
      .map-heading button { width: 100%; }
      .map-tools { flex-direction: column; align-items: stretch; }
      .map-tools select { width: 100%; }
      .network-map { height: 260px; }
    }
  </style>
  <script src="/portfolio/chrome.js" defer></script>
</head>
<body>
  <main>
    <header>
      <h1>Nordility</h1>
      <div class="timestamp" id="updated">--</div>
    </header>

    <section>
      <h2>Status</h2>
      <div class="status-grid">
        <div class="metric"><label>Connection</label><div id="state">Loading</div></div>
        <div class="metric"><label>Server</label><div id="server">--</div></div>
        <div class="metric"><label>Country</label><div id="country">--</div></div>
        <div class="metric"><label>IP</label><div id="ip">--</div></div>
      </div>
    </section>

    <section>
      <h2>Traffic path</h2>
      <p class="path-note">Connection route only; this view does not inspect destinations or traffic contents.</p>
      <ol class="network-path" id="network-path" aria-label="Current network path">
        <li class="network-node">
          <label>Source</label>
          <div>Connected device</div>
          <small>Client traffic</small>
        </li>
        <li class="network-node">
          <label>WireGuard</label>
          <div id="path-wireguard">Checking</div>
          <small>Tunnel to Nordility host</small>
        </li>
        <li class="network-node">
          <label>Gateway</label>
          <div>Nordility host</div>
          <small>VPN routing point</small>
        </li>
        <li class="network-node">
          <label>Internet route</label>
          <div id="path-route">Loading</div>
          <small id="path-exit">--</small>
          <small id="path-country">--</small>
        </li>
        <li class="network-node">
          <label>Destination</label>
          <div>Internet</div>
          <small id="path-ip">IP unavailable</small>
        </li>
      </ol>
    </section>

    <section>
      <div class="map-heading">
        <h2>Network map</h2>
        <div class="map-tools">
          <select id="map-base" aria-label="Map style" hidden></select>
          <span id="map-overlays"></span>
          <button id="locate-device" type="button">Locate this device</button>
        </div>
      </div>
      <div class="network-map" id="network-map" role="region" aria-label="Geographic network path"
        data-map-layers="__MAP_LAYERS__"></div>
      <p class="map-note" id="map-note">Loading approximate public egress location…</p>
    </section>

    <section>
      <h2>Controls</h2>
      <div class="controls">
        <button class="primary action-button" id="connect" type="button">Power On</button>
        <button class="danger action-button" id="disconnect" type="button">Power Off</button>
        <button class="action-button" id="rotate-fast" type="button">Rotate Fast</button>
        <button class="action-button" id="rotate-full" type="button">Rotate Full</button>
        <div class="full row">
          <select id="group"></select>
          <button class="action-button" id="connect-group" type="button">Connect</button>
        </div>
      </div>
      <p class="message" id="message"></p>
    </section>

    <section>
      <h2>Details</h2>
      <pre id="details">--</pre>
    </section>
  </main>

  <script>
    const $ = (id) => document.getElementById(id);
    let busy = false;
    let actionsEnabled = false;
    let deviceLocation = null;

    function setBusy(value) {
      busy = value;
      for (const button of document.querySelectorAll(".action-button")) {
        button.disabled = value || !actionsEnabled;
      }
      $("message").textContent = value ? "Working..." : $("message").textContent;
    }

    function statusValue(lines, key) {
      const prefix = key.toLowerCase() + ":";
      for (const line of lines) {
        if (line.toLowerCase().startsWith(prefix)) return line.slice(line.indexOf(":") + 1).trim();
      }
      return "";
    }

    function locationLabel(location, fallback) {
      return [location.city, location.region, location.country].filter(Boolean).join(", ") || fallback;
    }

    const mapElement = $("network-map");
    let map = null;
    let mapLayer = null;
    let drawnMap = "";
    let plotted = null;
    const drawnWorlds = new Set();

    function initMap() {
      if (map || !window.L) return map;
      // Both locations are approximate, so street-level zoom would only mislead.
      map = L.map(mapElement, {
        maxZoom: 12, scrollWheelZoom: false, worldCopyJump: true,
        // Draw well past the edges, or dots and the route vanish while dragging or zooming.
        renderer: L.svg({padding: 1})
      });
      map.setView([25, 0], 1);
      initBasemaps();
      mapLayer = L.layerGroup().addTo(map);
      map.on("move", drawWorlds);
      return map;
    }

    function initBasemaps() {
      let config = {bases: [], overlays: []};
      try { config = JSON.parse(mapElement.dataset.mapLayers || "{}"); } catch (error) { /* no basemap */ }
      const bases = config.bases || [];
      const overlays = config.overlays || [];
      if (!bases.length) return;
      let saved = {};
      try { saved = JSON.parse(localStorage.getItem("nordility.map") || "{}"); } catch (error) { /* ignore */ }
      const make = (def, zIndex) => L.tileLayer(def.url, Object.assign({
        attribution: def.attribution,
        // OpenStreetMap refuses tile requests without a Referer; send the origin only.
        referrerPolicy: "origin",
        zIndex: zIndex
      }, def.options || {}));
      const baseLayers = {};
      const overlayLayers = {};
      const state = {
        base: bases.some((b) => b.id === saved.base) ? saved.base : bases[0].id,
        overlays: (saved.overlays || []).filter((id) => overlays.some((o) => o.id === id))
      };
      const save = () => {
        try { localStorage.setItem("nordility.map", JSON.stringify(state)); } catch (error) { /* ignore */ }
      };
      const select = $("map-base");
      bases.forEach((def) => {
        baseLayers[def.id] = make(def, 1);
        select.add(new Option(def.label, def.id));
      });
      select.value = state.base;
      select.hidden = bases.length < 2;
      baseLayers[state.base].addTo(map);
      select.addEventListener("change", () => {
        map.removeLayer(baseLayers[state.base]);
        state.base = select.value;
        baseLayers[state.base].addTo(map);
        save();
      });
      overlays.forEach((def) => {
        overlayLayers[def.id] = make(def, 10);
        const label = document.createElement("label");
        const box = document.createElement("input");
        box.type = "checkbox";
        box.checked = state.overlays.includes(def.id);
        if (box.checked) overlayLayers[def.id].addTo(map);
        box.addEventListener("change", () => {
          if (box.checked) {
            overlayLayers[def.id].addTo(map);
            state.overlays.push(def.id);
          } else {
            map.removeLayer(overlayLayers[def.id]);
            state.overlays = state.overlays.filter((id) => id !== def.id);
          }
          save();
        });
        label.append(box, " " + def.label);
        $("map-overlays").append(label);
      });
    }

    function mapPoint(location) {
      if (!location || !Number.isFinite(location.latitude) || !Number.isFinite(location.longitude)) return null;
      return [location.latitude, location.longitude];
    }

    // The tiles repeat sideways, so repeat the route on every copy of the world in view.
    function drawWorlds() {
      if (!plotted) return;
      const bounds = map.getBounds();
      const first = Math.floor((bounds.getWest() - plotted.exit[1]) / 360) - 1;
      const last = Math.ceil((bounds.getEast() - plotted.exit[1]) / 360) + 1;
      // Only add copies that are missing: redrawing them all makes the labels flicker.
      for (let world = first; world <= last; world += 1) {
        if (drawnWorlds.has(world)) continue;
        drawnWorlds.add(world);
        const shift = (point) => [point[0], point[1] + world * 360];
        if (plotted.source) {
          L.polyline([shift(plotted.source), shift(plotted.exit)], {weight: 3, className: "map-route"}).addTo(mapLayer);
          drawNode(shift(plotted.source), "map-node-source", "This device", "bottom");
        }
        drawNode(shift(plotted.exit), "map-node-exit", plotted.exitName, "top");
      }
    }

    function drawNode(point, className, label, direction) {
      L.circleMarker(point, {radius: 8, weight: 3, className: "map-node " + className}).addTo(mapLayer);
      // A layer of its own: Leaflet holds back a marker's bound tooltip while the map is being dragged.
      L.tooltip({permanent: true, direction, offset: [0, direction === "top" ? -8 : 8]})
        .setLatLng(point).setContent(label).addTo(mapLayer);
    }

    function renderMap(egress) {
      if (!initMap()) {
        $("map-note").textContent = "The map could not be loaded; the logical traffic path remains above.";
        return;
      }
      const exitPoint = mapPoint(egress);
      const sourcePoint = mapPoint(deviceLocation);
      const exitName = window.currentlyConnected ? "VPN exit" : "Public egress";

      // Redraw only on change, so the 8s status poll does not undo the user's pan and zoom.
      const key = JSON.stringify([exitPoint, sourcePoint, exitName]);
      if (key !== drawnMap) {
        drawnMap = key;
        mapLayer.clearLayers();
        plotted = null;
        drawnWorlds.clear();
        if (exitPoint) {
          if (sourcePoint) {
            // Take the short way around the antimeridian.
            if (sourcePoint[1] - exitPoint[1] > 180) sourcePoint[1] -= 360;
            if (exitPoint[1] - sourcePoint[1] > 180) sourcePoint[1] += 360;
            map.fitBounds([sourcePoint, exitPoint], {padding: [48, 48], maxZoom: 8});
          } else {
            map.setView(exitPoint, 5);
          }
          plotted = {source: sourcePoint, exit: exitPoint, exitName};
          drawWorlds();
        }
      }

      if (!exitPoint) {
        $("map-note").textContent = "Public egress location is unavailable; the logical traffic path remains above.";
        return;
      }
      const exitLabel = locationLabel(egress, "approximate location");
      const route = "WireGuard → Nordility → " + (window.currentlyConnected ? "NordVPN" : "direct egress");
      $("map-note").textContent = sourcePoint
        ? `This device → ${route} → ${exitLabel}. Locations are approximate; traffic contents are not inspected.`
        : `${exitName}: ${exitLabel}. Choose “Locate this device” to draw the full route.`;
    }

    function renderStatus(data) {
      actionsEnabled = data.actions_enabled === true;
      const lines = (data.nordvpn_status || "").split("\\n").map((line) => line.trim()).filter(Boolean);
      const state = statusValue(lines, "Status") || "Unknown";
      const connected = state.toLowerCase().startsWith("connected");
      window.currentlyConnected = connected;
      const server = statusValue(lines, "Hostname") || statusValue(lines, "Server");
      const country = statusValue(lines, "Country") || data.public_country || "";
      const ip = statusValue(lines, "IP") || data.public_ip || "";
      const wireguard = (data.wireguard_interfaces || []).join(", ");
      $("state").textContent = state;
      $("state").className = connected ? "state-connected" : "state-disconnected";
      $("server").textContent = server || "--";
      $("country").textContent = country || "--";
      $("ip").textContent = ip || "--";
      $("network-path").dataset.connected = String(connected);
      $("path-wireguard").textContent = wireguard || "Not detected";
      $("path-route").textContent = connected ? "NordVPN tunnel" : "Direct connection";
      $("path-exit").textContent = connected ? (server || "VPN exit server") : "Local network";
      $("path-country").textContent = connected ? (country || "Location unavailable") : "Internet service provider";
      $("path-ip").textContent = ip ? "Public IP: " + ip : "Public IP unavailable";
      renderMap(data.egress_location || null);
      $("details").textContent = data.details || data.nordvpn_status || "--";
      $("updated").textContent = new Date().toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"});

      const select = $("group");
      if (!select.dataset.loaded) {
        for (const group of data.groups.full || []) {
          const option = document.createElement("option");
          option.value = group;
          option.textContent = group.replaceAll("_", " ");
          select.appendChild(option);
        }
        select.dataset.loaded = "1";
      }
      setBusy(false);
    }

    let messageIsError = false;

    async function refresh(timeoutMs) {
      const controller = timeoutMs ? new AbortController() : null;
      const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
      try {
        const response = await fetch("/api/status", {
          cache: "no-store",
          signal: controller ? controller.signal : undefined
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "status failed");
        renderStatus(data);
        if (messageIsError) {
          $("message").textContent = "";
          messageIsError = false;
        }
      } finally {
        if (timer) clearTimeout(timer);
      }
    }

    function delay(ms) {
      return new Promise((resolve) => setTimeout(resolve, ms));
    }

    // The action itself is not safe to retry (re-sending "connect"/"rotate"
    // would trigger a second, unwanted VPN switch). But NordVPN's own connect
    // can briefly disrupt the network path this page is served over, so a
    // "failed to fetch" on the action often just means the response never
    // made it back -- the action already ran. Before surfacing that as an
    // error, poll the read-only status endpoint a few times; if it recovers,
    // the action succeeded and there is nothing to report. Each attempt is
    // timeout-bounded so a single stalled connection cannot block the whole
    // loop -- and the caller -- indefinitely.
    async function statusRecovered(attempts = 4, intervalMs = 1500, timeoutMs = 4000) {
      for (let attempt = 0; attempt < attempts; attempt += 1) {
        await delay(intervalMs);
        try {
          await refresh(timeoutMs);
          return true;
        } catch (error) {
          // keep retrying until attempts are exhausted
        }
      }
      return false;
    }

    // Generous enough to cover a "full" rotation (up to 30s server-side wait)
    // plus command and WireGuard-repair time, but bounded so a connection
    // that stalls silently (dropped rather than reset, which is what a
    // routing change during "nordvpn connect" tends to do) cannot leave the
    // button stuck on "Working..." forever.
    const ACTION_TIMEOUT_MS = 90000;

    async function action(payload) {
      if (busy) return;
      setBusy(true);
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), ACTION_TIMEOUT_MS);
        let response;
        try {
          response = await fetch("/api/action", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify(payload),
            signal: controller.signal
          });
        } finally {
          clearTimeout(timer);
        }
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "action failed");
        $("message").textContent = data.message || "Done";
        messageIsError = false;
        renderStatus(data.status);
      } catch (error) {
        if (!(await statusRecovered())) {
          $("message").textContent = error.message;
          messageIsError = true;
        }
      } finally {
        setBusy(false);
      }
    }

    $("connect").addEventListener("click", () => action({action: "connect"}));
    $("disconnect").addEventListener("click", () => action({action: "disconnect"}));
    $("rotate-fast").addEventListener("click", () => action({action: "rotate", speed: "fast"}));
    $("rotate-full").addEventListener("click", () => action({action: "rotate", speed: "full"}));
    $("connect-group").addEventListener("click", () => action({action: "connect", group: $("group").value}));
    $("locate-device").addEventListener("click", () => {
      if (!navigator.geolocation) {
        $("map-note").textContent = "This browser does not provide device location.";
        return;
      }
      $("map-note").textContent = "Waiting for device location permission…";
      navigator.geolocation.getCurrentPosition(
        (position) => {
          deviceLocation = {latitude: position.coords.latitude, longitude: position.coords.longitude};
          refresh().catch((error) => { $("map-note").textContent = error.message; });
        },
        (error) => {
          // PERMISSION_DENIED is reported the same way whether the site was blocked or the OS
          // refused the browser (e.g. Safari with Location Services off, which never prompts).
          $("map-note").textContent = error.code === 1
            ? "Device location was denied. Allow location for this site in the browser, and make sure the system Location Services setting permits this browser (on iPhone/iPad/Mac: Privacy & Security → Location Services → Safari Websites)."
            : "Device location was not available: " + error.message;
        },
        {enableHighAccuracy: false, maximumAge: 300000, timeout: 10000}
      );
    });

    refresh().catch((error) => { $("message").textContent = error.message; messageIsError = true; });
    setInterval(() => { if (!busy) refresh().catch(() => {}); }, 8000);
  </script>
</body>
</html>
"""


@dataclass(frozen=True)
class ActionOutcome:
    result: CommandResult
    repair: WireGuardRestoreSummary


# socketserver.UnixStreamServer only exists where socket.AF_UNIX does, so on
# Windows the attribute is absent. Subclassing it unconditionally raised
# AttributeError at import time, which made the whole module -- and therefore
# `nordility --help` -- unusable on Windows, even though the documented Windows
# backend never touches a Unix socket.
#
# Defining the class only where the base exists keeps the module importable
# everywhere. The Unix-socket path is still unavailable on Windows, but that is
# now reported when it is requested rather than by refusing to start at all.
UNIX_SOCKETS_SUPPORTED = hasattr(socketserver, "UnixStreamServer")

if UNIX_SOCKETS_SUPPORTED:

    class ThreadingUnixHTTPServer(  # type: ignore[misc]
        socketserver.ThreadingMixIn, socketserver.UnixStreamServer
    ):
        """Threaded HTTP-over-Unix-socket server for the privileged control path."""

        daemon_threads = True

else:  # pragma: no cover - exercised only on platforms without AF_UNIX
    ThreadingUnixHTTPServer = None  # type: ignore[assignment,misc]


class NordilityWebController:
    def __init__(
        self,
        *,
        executable: str | None = None,
        backend: str = "auto",
        runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
        wireguard_interfaces: tuple[str, ...] = DEFAULT_WIREGUARD_INTERFACES,
        wireguard_config_dir: Path | None = None,
        wireguard_fwmark: int = DEFAULT_WIREGUARD_FWMARK,
        ip_rule_priority: int = DEFAULT_WIREGUARD_IP_RULE_PRIORITY,
        auto_login: bool = False,
        keepass_entry: str | None = DEFAULT_KEEPASS_ENTRY,
        keepass_profile: str | None = DEFAULT_KEEPASS_PROFILE,
    ) -> None:
        self.client = NordVPNClient(executable=executable, backend=backend, runner=runner)
        self._runner = runner
        self._wireguard_interfaces = wireguard_interfaces
        self._wireguard_config_dir = wireguard_config_dir
        self._wireguard_fwmark = wireguard_fwmark
        self._ip_rule_priority = ip_rule_priority
        self._auto_login = auto_login
        self._keepass_entry = keepass_entry
        self._keepass_profile = keepass_profile
        self._lock = threading.Lock()
        self._public_info_lock = threading.Lock()
        self._public_info_cache: dict[str, Any] = {}
        self._public_info_fetched_at: float = float("-inf")

    def _fetch_public_info(self) -> dict[str, Any]:
        with self._public_info_lock:
            now = time.monotonic()
            if (now - self._public_info_fetched_at) < _PUBLIC_INFO_TTL:
                return self._public_info_cache
            try:
                req = urllib.request.Request(
                    _PUBLIC_INFO_URL, headers={"Accept": "application/json"}
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                result = _public_location(data)
            except (urllib.error.URLError, OSError, ValueError):
                LOGGER.debug("Public IP lookup failed", exc_info=True)
                result = {}
            self._public_info_cache = result
            self._public_info_fetched_at = now
            return result

    def status(self) -> dict[str, Any]:
        nordvpn_status = self._run_text([self.client.executable, "status"])
        wireguard_interfaces = self._active_wireguard_interfaces()
        wg_fwmarks = self._run_text(["wg", "show", "all", "fwmark"])
        ip_rules = self._run_text(["ip", "rule", "show"])
        details = "\n\n".join(
            part
            for part in (
                "NordVPN:\n" + (nordvpn_status or "(no output)"),
                "WireGuard fwmarks:\n" + (wg_fwmarks or "(no output)"),
                "IP rules:\n" + (ip_rules or "(no output)"),
            )
            if part
        )
        out: dict[str, Any] = {
            "nordvpn_status": nordvpn_status,
            "wireguard_interfaces": wireguard_interfaces,
            "details": details,
            "groups": {speed: list(groups) for speed, groups in GROUPS_BY_SPEED.items()},
        }
        public = self._fetch_public_info()
        if public:
            out["egress_location"] = public
        if "disconnected" in nordvpn_status.lower() and public:
            out["public_ip"] = public.get("ip", "")
            out["public_country"] = public.get("country", "")
        return out

    def _active_wireguard_interfaces(self) -> list[str]:
        try:
            result = self._runner(
                ["wg", "show", "interfaces"],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError:
            LOGGER.debug("Could not enumerate WireGuard interfaces", exc_info=True)
            return []
        if result.returncode != 0:
            return []
        return _user_managed_wireguard_interfaces(
            result.stdout.split(),
            config_dir=self._wireguard_config_dir,
        )

    def perform_action(self, payload: dict[str, Any]) -> ActionOutcome:
        action = str(payload.get("action", "")).strip()
        with self._lock:
            if action == "connect":
                result = self.client.connect(
                    group=self._optional_group(payload.get("group")),
                    auto_login=self._auto_login,
                    keepass_entry=self._keepass_entry,
                    keepass_profile=self._keepass_profile,
                )
            elif action == "disconnect":
                result = self.client.disconnect()
            elif action == "rotate":
                speed = str(payload.get("speed", "fast")).strip().lower()
                if speed not in GROUPS_BY_SPEED:
                    raise ConfigurationError(f"Unsupported speed: {speed}")
                result = self.client.change(
                    speed=speed,
                    group=self._optional_group(payload.get("group")),
                    auto_login=self._auto_login,
                    keepass_entry=self._keepass_entry,
                    keepass_profile=self._keepass_profile,
                )
            else:
                raise ConfigurationError(f"Unsupported action: {action}")

            repair = restore_wireguard_after_nordvpn(
                self._runner,
                backend=self.client.backend,
                fwmark=self._wireguard_fwmark,
                ip_rule_priority=self._ip_rule_priority,
                wireguard_config_dir=self._wireguard_config_dir,
                ensure_interfaces=self._wireguard_interfaces,
            )
            return ActionOutcome(result=result, repair=repair)

    def _optional_group(self, raw_group: object) -> str | None:
        if raw_group is None:
            return None
        group = str(raw_group).strip()
        if not group:
            return None
        if group not in FULL_GROUPS:
            raise ConfigurationError(f"Unsupported group: {group}")
        return group

    def _run_text(self, command: list[str]) -> str:
        try:
            result = self._runner(command, capture_output=True, text=True, check=False)
        except (OSError, FileNotFoundError) as exc:
            return f"{command[0]} unavailable: {exc}"
        return (result.stdout or result.stderr or "").strip()


def _json_bytes(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True).encode("utf-8")


def _tile_origin(url: str) -> str:
    """Return the CSP ``img-src`` origin for a tile URL template, or raise."""
    parsed = urlsplit(url)
    origin = f"https://{parsed.netloc.replace('{s}', '*')}"
    if parsed.scheme != "https" or not re.fullmatch(
        r"https://(\*\.)?[A-Za-z0-9.-]+(:\d+)?", origin
    ):
        raise ConfigurationError("NORDILITY_TILE_URL must be an HTTPS tile URL template or 'off'")
    return origin


def _map_layers() -> tuple[dict[str, Any], tuple[str, ...]]:
    """Return the selectable map styles and the CSP ``img-src`` origins they need.

    ``NORDILITY_TILE_URL`` replaces the OpenStreetMap style (credit it with
    ``NORDILITY_TILE_ATTRIBUTION``); empty or ``off`` disables every basemap and overlay so
    the browser contacts no tile provider.
    """
    url = os.environ.get("NORDILITY_TILE_URL", DEFAULT_TILE_URL).strip()
    if url.lower() in {"", "off"}:
        return {"bases": [], "overlays": []}, ()
    bases = [dict(base) for base in MAP_BASES]
    if url != DEFAULT_TILE_URL:
        attribution = os.environ.get("NORDILITY_TILE_ATTRIBUTION", "").strip()
        bases[0].update(
            label="Custom", url=url, attribution=attribution or DEFAULT_TILE_ATTRIBUTION
        )
    overlays = [dict(overlay) for overlay in MAP_OVERLAYS]
    origins = tuple(dict.fromkeys(_tile_origin(layer["url"]) for layer in bases + overlays))
    return {"bases": bases, "overlays": overlays}, origins


def make_handler(
    controller: NordilityWebController,
    *,
    actions_enabled: bool = False,
    trusted_origin: str | None = None,
) -> type[BaseHTTPRequestHandler]:
    map_layers, tile_origins = _map_layers()
    page = INDEX_HTML.replace(
        "__MAP_LAYERS__", html.escape(json.dumps(map_layers, sort_keys=True))
    ).encode("utf-8")
    # Leaflet swaps discarded tiles for an inline blank GIF, hence data:.
    image_policy = f"img-src data: {' '.join(tile_origins)}; " if tile_origins else ""

    class NordilityWebHandler(BaseHTTPRequestHandler):
        server_version = "NordilityWeb/1.0"

        def _asset(self) -> tuple[bytes, str] | None:
            asset = PORTFOLIO_ASSETS.get(self.path)
            return None if asset is None else (asset[0].encode("utf-8"), asset[1])

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/" or self.path == "/index.html":
                self._send_bytes(HTTPStatus.OK, page, "text/html; charset=utf-8")
                return
            asset = self._asset()
            if asset is not None:
                self._send_bytes(HTTPStatus.OK, *asset)
                return
            if self.path == "/api/status":
                status = controller.status()
                status["actions_enabled"] = actions_enabled
                self._send_json(HTTPStatus.OK, status)
                return
            self.send_error(HTTPStatus.NOT_FOUND, "not found")

        def do_HEAD(self) -> None:  # noqa: N802
            if self.path == "/" or self.path == "/index.html":
                self._send_headers(
                    HTTPStatus.OK,
                    len(page),
                    "text/html; charset=utf-8",
                )
                return
            asset = self._asset()
            if asset is not None:
                self._send_headers(HTTPStatus.OK, len(asset[0]), asset[1])
                return
            if self.path == "/api/status":
                status = controller.status()
                status["actions_enabled"] = actions_enabled
                body = _json_bytes(status)
                self._send_headers(HTTPStatus.OK, len(body), "application/json; charset=utf-8")
                return
            self.send_error(HTTPStatus.NOT_FOUND, "not found")

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/api/action":
                self.send_error(HTTPStatus.NOT_FOUND, "not found")
                return
            if not actions_enabled or trusted_origin is None:
                self._send_json_safe(
                    HTTPStatus.FORBIDDEN,
                    {"error": "mutating actions require the protected Unix-socket transport"},
                )
                return
            if self.headers.get("Origin") != trusted_origin:
                self._send_json_safe(HTTPStatus.FORBIDDEN, {"error": "untrusted request origin"})
                return
            if self.headers.get("Host") != urlsplit(trusted_origin).netloc:
                self._send_json_safe(HTTPStatus.FORBIDDEN, {"error": "untrusted request host"})
                return
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                self._send_json_safe(
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                    {"error": "actions require application/json"},
                )
                return
            try:
                payload = self._read_json()
                outcome = controller.perform_action(payload)
            except NordilityError as exc:
                self._send_json_safe(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            except Exception as exc:  # pragma: no cover - runtime guard
                LOGGER.exception("web action failed")
                self._send_json_safe(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                return

            self._send_json_safe(
                HTTPStatus.OK,
                {
                    "message": outcome.result.message + outcome.repair.message_suffix(),
                    "repair": outcome.repair.describe(),
                    "status": controller.status(),
                },
            )

        def log_message(self, fmt: str, *args: object) -> None:
            LOGGER.info("%s - %s", self.address_string(), fmt % args)

        def address_string(self) -> str:
            if actions_enabled:
                return "trusted-unix-peer"
            return super().address_string()

        def _read_json(self) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                raise ConfigurationError("invalid Content-Length") from None
            if length <= 0:
                return {}
            if length > MAX_REQUEST_BODY_BYTES:
                raise ConfigurationError("request body is too large")
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except ValueError:
                raise ConfigurationError("request body must be valid UTF-8 JSON") from None
            if not isinstance(data, dict):
                raise ConfigurationError("request body must be a JSON object")
            return data

        def _send_json(self, status: HTTPStatus, data: dict[str, Any]) -> None:
            self._send_bytes(status, _json_bytes(data), "application/json; charset=utf-8")

        def _send_json_safe(self, status: HTTPStatus, data: dict[str, Any]) -> None:
            """Send a JSON response, tolerating a client that has already gone away.

            Mutating actions can run long enough (NordVPN reconnect plus the
            WireGuard repair pass) that the caller's connection drops before the
            response is written. That is not an action failure -- the action
            already ran -- so it must not be logged or retried as one.
            """
            try:
                self._send_json(status, data)
            except (BrokenPipeError, ConnectionError) as exc:
                LOGGER.info("client disconnected before the response could be sent: %s", exc)

        def _send_bytes(self, status: HTTPStatus, body: bytes, content_type: str) -> None:
            self._send_headers(status, len(body), content_type)
            self.wfile.write(body)

        def _send_headers(self, status: HTTPStatus, content_length: int, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(content_length))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            # The theme and top bar are served from this module's own root-owned copies under
            # /portfolio/, so the policy allows exactly that path and no other external file.
            assets = f"{trusted_origin}{PORTFOLIO_PREFIX}" if trusted_origin else "'self'"
            self.send_header(
                "Content-Security-Policy",
                f"default-src 'none'; style-src 'unsafe-inline' {assets}; "
                f"script-src 'unsafe-inline' {assets}; connect-src 'self'; "
                f"{image_policy}base-uri 'none'; frame-ancestors 'none'",
            )
            self.end_headers()

    return NordilityWebHandler


def _validate_trusted_origin(raw_origin: str) -> str:
    parsed = urlsplit(raw_origin)
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ConfigurationError("--trusted-origin must be one canonical HTTPS origin")
    return f"https://{parsed.netloc}"


def _validate_socket_parent(socket_path: Path) -> None:
    if not socket_path.is_absolute():
        raise ConfigurationError("--unix-socket must be an absolute path")
    if socket_path.exists() or socket_path.is_symlink():
        raise ConfigurationError("refusing to replace an existing Unix-socket path")
    parent = socket_path.parent
    if parent.is_symlink() or not parent.is_dir():
        raise ConfigurationError("Unix-socket parent must be a non-symlink directory")
    metadata = parent.stat()
    if metadata.st_mode & 0o022:
        raise ConfigurationError("Unix-socket parent must not be group/world writable")


def run_web_server(args: argparse.Namespace) -> None:
    controller = NordilityWebController(
        executable=args.executable,
        backend=args.backend,
        wireguard_interfaces=tuple(args.wireguard_interfaces or DEFAULT_WIREGUARD_INTERFACES),
        wireguard_fwmark=args.wireguard_fwmark,
        ip_rule_priority=args.ip_rule_priority,
        auto_login=args.auto_login,
        keepass_entry=args.keepass_entry,
        keepass_profile=args.keepass_profile,
    )
    socket_path: Path | None = None
    socket_inode: int | None = None
    if args.unix_socket:
        if not UNIX_SOCKETS_SUPPORTED:
            raise SystemExit(
                "--unix-socket is not available on this platform: it has no "
                "AF_UNIX support. Run without --unix-socket to serve the "
                "status-only TCP interface instead."
            )
        trusted_origin = _validate_trusted_origin(args.trusted_origin or "")
        socket_path = Path(args.unix_socket)
        _validate_socket_parent(socket_path)
        server = ThreadingUnixHTTPServer(
            str(socket_path),
            make_handler(
                controller,
                actions_enabled=True,
                trusted_origin=trusted_origin,
            ),
        )
        os.chmod(socket_path, DEFAULT_WEB_SOCKET_MODE)
        socket_inode = socket_path.lstat().st_ino
        LOGGER.info(
            "Serving privileged nordility web UI on Unix socket %s for %s",
            socket_path,
            trusted_origin,
        )
    else:
        host = args.host or DEFAULT_WEB_HOST
        server = ThreadingHTTPServer((host, args.port), make_handler(controller))
        LOGGER.warning(
            "Serving status-only nordility web UI on http://%s:%d; actions are disabled on TCP",
            host,
            args.port,
        )
    try:
        server.serve_forever()
    finally:
        server.server_close()
        if socket_path is not None and socket_inode is not None:
            try:
                metadata = socket_path.lstat()
                if stat.S_ISSOCK(metadata.st_mode) and metadata.st_ino == socket_inode:
                    socket_path.unlink()
            except FileNotFoundError:
                pass
