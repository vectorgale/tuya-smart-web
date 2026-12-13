(() => {
  "use strict";

  const state = {
    config: null,
    runtime: "web",
    homes: [],
    selectedHomeId: "",
    devices: [],
    scenes: [],
    roomFilter: "All",
    categoryFilter: "all",
    search: "",
    selectedDeviceId: null,
    focusedDpCode: null,
    pollIntervalMs: 10000,
    pollTimer: null,
    isDraggingSlider: false,
    modalMode: "sharing",
    qrPollTimer: null,
    qrCountdownTimer: null,
    qrToken: "",
    qrUserCode: "",
    qrExpiresAt: 0,
    logs: [],
  };

  // ==========================================================================
  // SVG Icons
  // ==========================================================================
  const ICONS = {
    light: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18h6M10 22h4M12 2a7 7 0 0 0-4 12.74V16a1 1 0 0 0 1 1h6a1 1 0 0 0 1-1v-1.26A7 7 0 0 0 12 2z"/></svg>`,
    plug: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22v-5M9 8V2M15 8V2M18 8v5a6 6 0 0 1-12 0V8h12z"/></svg>`,
    climate: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 14.76V3.5a2.5 2.5 0 0 0-5 0v11.26a4.5 4.5 0 1 0 5 0z"/></svg>`,
    sensor: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0M8.53 16.11a6 6 0 0 1 6.95 0M12 20h.01M1.42 9a16 16 0 0 1 21.16 0"/></svg>`,
    switch: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="3"/><path d="M12 8v8M9 12h6"/></svg>`,
    curtain: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 4h18M5 4v16M19 4v16M9 4v12M15 4v12M5 16h14"/></svg>`,
    security: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
    other: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2"/><circle cx="12" cy="12" r="3"/></svg>`,
    power: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/></svg>`,
    film: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="2" width="20" height="20" rx="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/></svg>`,
    sun: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>`,
    moon: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`,
    sparkles: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3l1.9 5.8L20 10.7l-5.8 1.9L12 18.5l-1.9-5.9L4 10.7l6.1-1.9L12 3z"/></svg>`,
  };

  const COLOR_PRESETS = [
    { name: "Warm White", hex: "#ffd8a8" },
    { name: "Sunset Orange", hex: "#ff6b2c" },
    { name: "Cyber Cyan", hex: "#22d3ee" },
    { name: "Cinema Purple", hex: "#a855f7" },
    { name: "Emerald", hex: "#22c55e" },
    { name: "Coral Pink", hex: "#f43f5e" },
  ];

  // ==========================================================================
  // Utilities
  // ==========================================================================
  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatDpValue(dp, rawVal = dp.value) {
    if (rawVal === null || rawVal === undefined) return "--";
    if (dp.type === "Boolean") return rawVal ? "ON" : "OFF";
    if (dp.type === "Integer") {
      const scale = Number(dp.spec?.scale || 0);
      const unit = dp.spec?.unit || "";
      const num = Number(rawVal);
      if (Number.isNaN(num)) return String(rawVal);
      const scaled = scale > 0 ? (num / Math.pow(10, scale)).toFixed(scale) : String(num);
      return unit ? `${scaled} ${unit}` : scaled;
    }
    return String(rawVal);
  }

  const CHANNEL_SWITCH_RE = /^(?:switch(?:_?(?:usb|led|ch|channel)?_?\d+|_usb)|usb_switch_?\d+)$/i;
  const GENERIC_SWITCH_LABEL_RE = /^(?:switch|usb\s*switch|switch\s*usb|switch\s*led|switch\s*ch|switch\s*channel)[\s_-]*\d*$/i;

  function getChannelSwitchDps(device) {
    return (device.dataPoints || []).filter(
      (dp) => dp.type === "Boolean" && dp.mode === "rw" && CHANNEL_SWITCH_RE.test(dp.code)
    );
  }

  function getSplitSwitchTitle(device, dp) {
    const label = (dp.label || dp.code || "").trim();
    if (!label || GENERIC_SWITCH_LABEL_RE.test(label)) {
      return `${device.name} · ${label || dp.code}`;
    }
    return label;
  }

  function expandDevicesToTiles(devices) {
    const tiles = [];
    for (const dev of devices) {
      const channels = getChannelSwitchDps(dev);
      if (channels.length >= 2) {
        channels.forEach((dp, idx) => {
          tiles.push({
            device: dev,
            isSplitSwitch: true,
            switchDp: dp,
            channelIndex: idx + 1,
            channelTotal: channels.length,
            title: getSplitSwitchTitle(dev, dp),
          });
        });
      } else {
        tiles.push({
          device: dev,
          isSplitSwitch: false,
          switchDp: getPowerDp(dev),
          title: dev.name,
        });
      }
    }
    return tiles;
  }

  function getPowerDp(device) {
    const priority = ["switch_led", "switch_1", "switch", "power"];
    for (const code of priority) {
      const found = (device.dataPoints || []).find((d) => d.code === code && d.type === "Boolean");
      if (found) return found;
    }
    return (device.dataPoints || []).find((d) => d.type === "Boolean" && d.mode === "rw") || null;
  }

  function isDeviceOn(device) {
    const channels = getChannelSwitchDps(device);
    if (channels.length >= 2) return channels.some((c) => Boolean(c.value));
    const p = getPowerDp(device);
    if (p) return Boolean(p.value);
    const pos = (device.dataPoints || []).find((d) => d.code === "percent_control" || d.code === "percent_state");
    if (pos) return Number(pos.value) > 0;
    return device.online;
  }

  // Tuya colour_data_v2 HSV (h:0..360, s:0..1000, v:0..1000) <-> Hex
  function tuyaHsvToHex(raw) {
    let obj = raw;
    if (typeof raw === "string") {
      try { obj = JSON.parse(raw); } catch { return "#ff6b2c"; }
    }
    if (!obj || typeof obj !== "object") return "#ff6b2c";
    const h = ((Number(obj.h) || 0) % 360 + 360) % 360;
    const s = Math.max(0, Math.min(1, (Number(obj.s) || 0) / 1000));
    const v = Math.max(0, Math.min(1, (Number(obj.v) || 1000) / 1000));
    const c = v * s;
    const x = c * (1 - Math.abs(((h / 60) % 2) - 1));
    const m = v - c;
    let r = 0, g = 0, b = 0;
    if (h < 60) [r, g, b] = [c, x, 0];
    else if (h < 120) [r, g, b] = [x, c, 0];
    else if (h < 180) [r, g, b] = [0, c, x];
    else if (h < 240) [r, g, b] = [0, x, c];
    else if (h < 300) [r, g, b] = [x, 0, c];
    else [r, g, b] = [c, 0, x];
    const toHex = (n) => Math.round((n + m) * 255).toString(16).padStart(2, "0");
    return `#${toHex(r)}${toHex(g)}${toHex(b)}`;
  }

  function hexToTuyaHsv(hex) {
    const clean = hex.replace("#", "");
    const r = parseInt(clean.slice(0, 2), 16) / 255;
    const g = parseInt(clean.slice(2, 4), 16) / 255;
    const b = parseInt(clean.slice(4, 6), 16) / 255;
    const max = Math.max(r, g, b);
    const min = Math.min(r, g, b);
    const d = max - min;
    let h = 0;
    if (d !== 0) {
      if (max === r) h = 60 * (((g - b) / d) % 6);
      else if (max === g) h = 60 * ((b - r) / d + 2);
      else h = 60 * ((r - g) / d + 4);
    }
    if (h < 0) h += 360;
    const s = max === 0 ? 0 : d / max;
    return {
      h: Math.round(h),
      s: Math.round(s * 1000),
      v: Math.max(10, Math.round(max * 1000)),
    };
  }

  function toast(message, type = "ok") {
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    $("toastStack").appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateY(8px)";
      el.style.transition = "all 0.2s ease";
      setTimeout(() => el.remove(), 220);
    }, 3200);
  }

  function addLog(entry) {
    state.logs.unshift({
      time: new Date().toLocaleTimeString(),
      ...entry,
    });
    if (state.logs.length > 80) state.logs.pop();
    $("logCountBadge").textContent = String(state.logs.length);
    if (!$("logModal").hidden) renderLogs();
  }

  // ==========================================================================
  // API Calls
  // ==========================================================================
  async function api(path, options = {}) {
    const resp = await fetch(path, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (!resp.ok && data.ok !== false) {
      data.ok = false;
      data.error = data.error || `HTTP ${resp.status}`;
    }
    return data;
  }

  async function loadInitial() {
    const [health, cfgRes, scenesRes] = await Promise.all([
      api("/api/health"),
      api("/api/config"),
      api("/api/scenes"),
    ]);

    if (health.ok) {
      state.runtime = health.runtime || "local";
      $("runtimeSubtitle").textContent = `Local ${state.runtime === "node" ? "Node.js" : "Windows"} Bridge · Tuya OpenAPI v2.0`;
    }
    if (cfgRes.ok) {
      state.config = cfgRes.config;
      state.pollIntervalMs = Number(state.config.pollIntervalMs ?? 10000);
      $("pollSelect").value = String(state.pollIntervalMs);
      updateModeBadge();
    }
    if (scenesRes.ok) {
      state.scenes = scenesRes.scenes || [];
      renderScenes();
    }

    await loadHomesAndDevices();
    restartPolling();
  }

  async function loadHomesAndDevices() {
    hideError();
    const homesRes = await api("/api/homes");
    if (homesRes.ok) {
      state.homes = homesRes.homes || [];
      if (!state.selectedHomeId || !state.homes.some((h) => h.id === state.selectedHomeId)) {
        state.selectedHomeId = state.homes[0]?.id || "";
      }
      renderHomeSelect();
    }
    await refreshDevices(false);
  }

  async function refreshDevices(silent = false) {
    if (state.isDraggingSlider && silent) return;
    if (!silent) $("refreshBtn").classList.add("spinning");
    try {
      const q = state.selectedHomeId ? `?homeId=${encodeURIComponent(state.selectedHomeId)}` : "";
      const res = await api(`/api/devices${q}`);
      if (!res.ok) {
        showError(res.error || "Unable to fetch devices from Tuya Cloud.");
        if (!silent) toast(res.error || "Failed to load devices", "err");
        return;
      }
      hideError();
      state.devices = res.devices || [];
      renderAll();
    } finally {
      $("refreshBtn").classList.remove("spinning");
    }
  }

  async function sendCommands(deviceId, commands, labelHint = "") {
    const device = state.devices.find((d) => d.id === deviceId);
    const devName = device ? device.name : deviceId;

    // Optimistic local update for snappy UX
    if (device && device.online) {
      for (const c of commands) {
        const dp = (device.dataPoints || []).find((d) => d.code === c.code);
        if (dp) {
          dp.value = dp.type === "Json" && typeof c.value !== "string" ? JSON.stringify(c.value) : c.value;
        }
      }
      renderAll();
    }

    const res = await api(`/api/devices/${encodeURIComponent(deviceId)}/commands`, {
      method: "POST",
      body: JSON.stringify({ commands }),
    });

    addLog({
      ok: res.ok,
      device: devName,
      payload: JSON.stringify(commands),
      latencyMs: res.latencyMs ?? 0,
      error: res.error || "",
    });

    if (!res.ok) {
      toast(res.error || `Command failed for ${devName}`, "err");
      await refreshDevices(true);
      return false;
    }

    if (res.device) {
      const idx = state.devices.findIndex((d) => d.id === deviceId);
      if (idx >= 0) state.devices[idx] = res.device;
      renderAll();
    } else if (state.config?.mode === "cloud" || state.config?.mode === "sharing") {
      // Refresh single device state shortly after live command
      setTimeout(async () => {
        const one = await api(`/api/devices/${encodeURIComponent(deviceId)}`);
        if (one.ok && one.device) {
          const idx = state.devices.findIndex((d) => d.id === deviceId);
          if (idx >= 0) state.devices[idx] = one.device;
          renderAll();
        }
      }, 650);
    }

    if (labelHint) toast(`${devName}: ${labelHint}`, "ok");
    return true;
  }

  // ==========================================================================
  // Rendering
  // ==========================================================================
  function updateModeBadge() {
    const mode = state.config?.mode || "demo";
    const isLive = mode === "cloud" || mode === "sharing";
    const pill = $("modeBadgeBtn");
    pill.classList.toggle("cloud", isLive);
    if (mode === "sharing") {
      const acct = state.config.sharingUsername || state.config.sharingUserCode || "Linked";
      $("modeBadgeText").textContent = `Smart Life QR · ${acct}`;
    } else if (mode === "cloud") {
      $("modeBadgeText").textContent = `Tuya Cloud · ${(state.config.region || "eu").toUpperCase()}`;
    } else {
      $("modeBadgeText").textContent = "Interactive Demo Mode";
    }
    $("demoBanner").hidden = isLive;
  }

  function showError(msg) {
    $("errorBannerMsg").textContent = msg;
    $("errorBanner").hidden = false;
  }

  function hideError() {
    $("errorBanner").hidden = true;
  }

  function renderHomeSelect() {
    const sel = $("homeSelect");
    const opts = state.homes.map(
      (h) => `<option value="${escapeHtml(h.id)}">${escapeHtml(h.name)}</option>`
    );
    if (state.homes.length > 1) {
      opts.push(`<option value="all">All Homes</option>`);
    }
    sel.innerHTML = opts.join("");
    sel.value = state.selectedHomeId || "all";
  }

  function renderAll() {
    renderKpis();
    renderFilters();
    renderDevices();
    if (state.selectedDeviceId) {
      const dev = state.devices.find((d) => d.id === state.selectedDeviceId);
      if (dev) renderDrawer(dev);
    }
  }

  function renderKpis() {
    const totalDevices = state.devices.length;
    const onlineDevices = state.devices.filter((d) => d.online).length;
    const tiles = expandDevicesToTiles(state.devices);
    const activeTiles = tiles.filter((t) =>
      t.device.online && (t.isSplitSwitch ? Boolean(t.switchDp?.value) : isDeviceOn(t.device))
    ).length;

    $("kpiActive").textContent = `${activeTiles} / ${tiles.length}`;
    $("kpiActiveMeta").textContent =
      tiles.length !== totalDevices
        ? `${activeTiles} active across ${totalDevices} physical devices`
        : activeTiles === 1
        ? "1 device active"
        : `${activeTiles} devices active`;

    $("kpiOnline").textContent = `${onlineDevices} Online`;
    $("kpiOfflineMeta").textContent = `${totalDevices - onlineDevices} offline`;

    // Sum live Watts from plugs + average temperature from sensors/thermostats
    let watts = 0;
    let hasWatts = false;
    const temps = [];
    for (const d of state.devices) {
      for (const dp of d.dataPoints || []) {
        if (dp.code === "cur_power" && dp.value !== null) {
          const scale = Number(dp.spec?.scale || 1);
          watts += Number(dp.value) / Math.pow(10, scale);
          hasWatts = true;
        }
        if ((dp.code === "va_temperature" || dp.code === "temp_current") && dp.value !== null) {
          const scale = Number(dp.spec?.scale || 1);
          temps.push(Number(dp.value) / Math.pow(10, scale));
        }
      }
    }
    $("kpiEnergy").textContent = hasWatts ? `${watts.toFixed(1)} W` : temps.length ? `${(temps.reduce((a, b) => a + b, 0) / temps.length).toFixed(1)} °C` : "Ready";
    if (temps.length) {
      const avg = temps.reduce((a, b) => a + b, 0) / temps.length;
      $("kpiClimateMeta").textContent = `Avg climate: ${avg.toFixed(1)} °C across ${temps.length} sensor${temps.length > 1 ? "s" : ""}`;
    } else {
      $("kpiClimateMeta").textContent = hasWatts ? "Real-time smart plug load" : "No telemetry sensors yet";
    }
  }

  function renderFilters() {
    const rooms = ["All", ...Array.from(new Set(state.devices.map((d) => d.room || "General")))];
    if (!rooms.includes(state.roomFilter)) state.roomFilter = "All";

    $("roomFilters").innerHTML = rooms
      .map(
        (r) =>
          `<button class="filter-chip ${state.roomFilter === r ? "active" : ""}" data-room="${escapeHtml(r)}">${escapeHtml(r)}</button>`
      )
      .join("");

    const cats = [
      { id: "all", label: "All Types" },
      { id: "light", label: "Lights" },
      { id: "plug", label: "Plugs" },
      { id: "climate", label: "Climate" },
      { id: "sensor", label: "Sensors" },
      { id: "curtain", label: "Blinds" },
      { id: "switch", label: "Switches" },
    ];

    $("categoryFilters").innerHTML = cats
      .map(
        (c) =>
          `<button class="filter-chip ${state.categoryFilter === c.id ? "active" : ""}" data-cat="${c.id}">${c.label}</button>`
      )
      .join("");
  }

  function getFilteredTiles() {
    const q = state.search.trim().toLowerCase();
    const allTiles = expandDevicesToTiles(state.devices);
    return allTiles.filter((tile) => {
      const d = tile.device;
      if (state.roomFilter !== "All" && (d.room || "General") !== state.roomFilter) return false;
      if (state.categoryFilter !== "all" && d.category !== state.categoryFilter) return false;
      if (q) {
        const dpHay = tile.isSplitSwitch
          ? `${tile.title} ${tile.switchDp.code} ${tile.switchDp.label}`
          : (d.dataPoints || []).map((p) => `${p.code} ${p.label}`).join(" ");
        const hay = `${tile.title} ${d.name} ${d.room} ${d.productName} ${d.rawCategory} ${dpHay}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function getDeviceAccentStyle(device) {
    if (device.category === "light") {
      const modeDp = (device.dataPoints || []).find((d) => d.code === "work_mode");
      const colorDp = (device.dataPoints || []).find((d) => d.code === "colour_data_v2" || d.code === "colour_data");
      if (colorDp && (!modeDp || modeDp.value === "colour")) {
        const hex = tuyaHsvToHex(colorDp.value);
        return `--device-glow:${hex}; --device-glow-soft:${hex}26;`;
      }
      return `--device-glow:#f59e0b; --device-glow-soft:rgba(245,158,11,0.16);`;
    }
    if (device.category === "climate") return `--device-glow:#22d3ee; --device-glow-soft:rgba(34,211,238,0.15);`;
    if (device.category === "sensor") return `--device-glow:#22c55e; --device-glow-soft:rgba(34,197,94,0.15);`;
    return "";
  }

  function buildCardPreview(device) {
    const dps = device.dataPoints || [];
    const parts = [];

    // Inline brightness slider for lights
    const bright = dps.find((d) => d.code === "bright_value_v2" || d.code === "bright_value");
    if (bright && bright.mode === "rw") {
      const min = bright.spec?.min ?? 10;
      const max = bright.spec?.max ?? 1000;
      const step = bright.spec?.step ?? 10;
      const val = Number(bright.value ?? min);
      const pct = Math.round(((val - min) / Math.max(1, max - min)) * 100);
      parts.push(`
        <div class="inline-slider-row" data-no-drawer>
          <span>Dim</span>
          <input type="range" class="card-range" data-dev="${escapeHtml(device.id)}" data-code="${escapeHtml(bright.code)}"
                 min="${min}" max="${max}" step="${step}" value="${val}" ${!device.online ? "disabled" : ""} />
          <strong>${pct}%</strong>
        </div>
      `);
    }

    // Inline blinds slider
    const blind = dps.find((d) => d.code === "percent_control");
    if (blind && blind.mode === "rw") {
      const val = Number(blind.value ?? 0);
      parts.push(`
        <div class="inline-slider-row" data-no-drawer>
          <span>Open</span>
          <input type="range" class="card-range" data-dev="${escapeHtml(device.id)}" data-code="${escapeHtml(blind.code)}"
                 min="0" max="100" step="5" value="${val}" ${!device.online ? "disabled" : ""} />
          <strong>${val}%</strong>
        </div>
      `);
    }

    // Inline thermostat target stepper
    const targetTemp = dps.find((d) => d.code === "temp_set" && d.mode === "rw");
    if (targetTemp) {
      const cur = dps.find((d) => d.code === "temp_current");
      parts.push(`
        <div class="inline-temp-row" data-no-drawer>
          <div class="metric-pill"><span>Now</span><strong>${cur ? formatDpValue(cur) : "--"}</strong></div>
          <div class="stepper-group">
            <button class="step-btn" data-step-dev="${escapeHtml(device.id)}" data-step-code="${escapeHtml(targetTemp.code)}" data-step-dir="-1" ${!device.online ? "disabled" : ""}>−</button>
            <strong style="min-width:52px;text-align:center;">${formatDpValue(targetTemp)}</strong>
            <button class="step-btn" data-step-dev="${escapeHtml(device.id)}" data-step-code="${escapeHtml(targetTemp.code)}" data-step-dir="1" ${!device.online ? "disabled" : ""}>+</button>
          </div>
        </div>
      `);
    }

    // Read-only telemetry pills (Power, Temp, Humidity, PM2.5, Battery)
    const roMetrics = dps
      .filter((d) => d.mode === "ro" && d.code !== "percent_state" && d.code !== "temp_current")
      .slice(0, 3);
    if (roMetrics.length) {
      parts.push(
        `<div class="preview-metrics">${roMetrics
          .map((m) => `<div class="metric-pill"><span>${escapeHtml(m.label)}</span><strong>${escapeHtml(formatDpValue(m))}</strong></div>`)
          .join("")}</div>`
      );
    }

    if (!parts.length) {
      const modeDp = dps.find((d) => d.type === "Enum");
      const summary = modeDp ? `Mode: ${modeDp.value}` : `${dps.length} Data Point${dps.length === 1 ? "" : "s"}`;
      parts.push(`<div class="preview-metrics"><div class="metric-pill"><span>Status</span><strong>${escapeHtml(device.online ? summary : "Offline")}</strong></div></div>`);
    }

    return `<div class="device-preview">${parts.join("")}</div>`;
  }

  function buildSplitSwitchPreview(tile) {
    const { device, switchDp, channelIndex, channelTotal } = tile;
    const pills = [
      `<div class="metric-pill"><span>State</span><strong>${device.online ? (switchDp.value ? "ON" : "OFF") : "Offline"}</strong></div>`,
      `<div class="metric-pill"><span>Channel</span><strong>${channelIndex} / ${channelTotal}</strong></div>`,
    ];

    // Show matching per-channel countdown if active (e.g. countdown_1 for switch_1)
    const numMatch = switchDp.code.match(/(\d+)$/);
    if (numMatch) {
      const cd = (device.dataPoints || []).find((d) => d.code === `countdown_${numMatch[1]}` && Number(d.value) > 0);
      if (cd) {
        pills.push(`<div class="metric-pill"><span>Timer</span><strong>${escapeHtml(formatDpValue(cd))}</strong></div>`);
      }
    }

    return `<div class="device-preview"><div class="preview-metrics">${pills.join("")}</div></div>`;
  }

  function renderDevices() {
    const tiles = getFilteredTiles();
    const grid = $("devicesGrid");
    if (!tiles.length) {
      grid.innerHTML = `<div class="empty-state">
        <strong>No devices match your filter</strong>
        <p style="margin:6px 0 0;font-size:13px;">Try clearing your search, switching homes, or connecting your Tuya Cloud account.</p>
      </div>`;
      return;
    }

    grid.innerHTML = tiles
      .map((tile) => {
        const dev = tile.device;
        const powerDp = tile.switchDp;
        const on = dev.online && (tile.isSplitSwitch ? Boolean(powerDp?.value) : isDeviceOn(dev));
        const iconSvg = ICONS[dev.category] || ICONS.other;
        const accentStyle = getDeviceAccentStyle(dev);
        const metaRight = tile.isSplitSwitch
          ? `${escapeHtml(dev.name)} · ${escapeHtml(powerDp.code)}`
          : dev.online
          ? escapeHtml(dev.rawCategory)
          : "Offline";

        return `
          <article class="device-card ${on ? "is-on" : ""} ${!dev.online ? "is-offline" : ""} ${tile.isSplitSwitch ? "is-split-switch" : ""}"
                   data-device-id="${escapeHtml(dev.id)}"
                   ${tile.isSplitSwitch ? `data-focus-dp="${escapeHtml(powerDp.code)}"` : ""}
                   style="${accentStyle}">
            <div class="device-card-top">
              <div class="device-identity">
                <div class="device-icon">${iconSvg}</div>
                <div style="min-width:0;">
                  <div class="device-name">${escapeHtml(tile.title)}</div>
                  <div class="device-meta">
                    <span class="status-dot ${dev.online ? "" : "offline"}"></span>
                    <span>${escapeHtml(dev.room || "General")}</span>
                    <span>·</span>
                    <span class="meta-truncate">${metaRight}</span>
                  </div>
                </div>
              </div>
              ${
                powerDp
                  ? `<button class="power-btn ${powerDp.value ? "on" : ""}"
                             data-power-dev="${escapeHtml(dev.id)}"
                             data-power-code="${escapeHtml(powerDp.code)}"
                             data-no-drawer
                             title="${powerDp.value ? "Turn Off" : "Turn On"}"
                             ${!dev.online ? "disabled" : ""}>${ICONS.power}</button>`
                  : ""
              }
            </div>
            ${tile.isSplitSwitch ? buildSplitSwitchPreview(tile) : buildCardPreview(dev)}
          </article>
        `;
      })
      .join("");
  }

  function renderScenes() {
    const grid = $("scenesGrid");
    if (!state.scenes.length) {
      grid.innerHTML = `<div class="empty-state" style="padding:22px;">No scenes yet. Click <strong>+ New Scene</strong> to build a multi-device macro.</div>`;
      return;
    }
    grid.innerHTML = state.scenes
      .map(
        (sc) => `
        <div class="scene-card" data-run-scene="${escapeHtml(sc.id)}">
          <div class="scene-card-left">
            <div class="scene-icon">${ICONS[sc.icon] || ICONS.sparkles}</div>
            <div style="min-width:0;">
              <div class="scene-name">${escapeHtml(sc.name)}</div>
              <div class="scene-desc">${escapeHtml(sc.description || `${(sc.actions || []).length} actions`)}</div>
            </div>
          </div>
          <button class="scene-delete-btn" data-del-scene="${escapeHtml(sc.id)}" title="Delete Scene" aria-label="Delete Scene">✕</button>
        </div>
      `
      )
      .join("");
  }

  // ==========================================================================
  // Device Detail Drawer (Dynamic DP Control Generator)
  // ==========================================================================
  function openDrawer(deviceId, focusDpCode = null) {
    const dev = state.devices.find((d) => d.id === deviceId);
    if (!dev) return;
    state.selectedDeviceId = deviceId;
    state.focusedDpCode = focusDpCode;
    renderDrawer(dev);
    $("drawerBackdrop").hidden = false;
    $("deviceDrawer").classList.add("open");
    $("deviceDrawer").setAttribute("aria-hidden", "false");
  }

  function closeDrawer() {
    state.selectedDeviceId = null;
    state.focusedDpCode = null;
    $("drawerBackdrop").hidden = true;
    $("deviceDrawer").classList.remove("open");
    $("deviceDrawer").setAttribute("aria-hidden", "true");
  }

  function renderDrawer(device) {
    $("drawerIcon").innerHTML = ICONS[device.category] || ICONS.other;
    $("drawerName").textContent = device.name;
    $("drawerMeta").textContent = `${device.room || "General"} · ${device.productName || device.rawCategory} · ${device.online ? "Online" : "Offline"}`;

    const dps = device.dataPoints || [];
    const rwDps = dps.filter((d) => d.mode === "rw");
    const roDps = dps.filter((d) => d.mode === "ro");
    const html = [];

    if (!device.online) {
      html.push(`<div class="error-banner" style="padding:10px 14px;">
        <span>This device is currently offline. Commands cannot be delivered until it reconnects.</span>
      </div>`);
    }

    if (rwDps.length) {
      html.push(`<div class="dp-section-title">Controls (${rwDps.length})</div>`);
      for (const dp of rwDps) {
        html.push(renderDpControl(device, dp));
      }
    }

    if (roDps.length) {
      html.push(`<div class="dp-section-title">Live Telemetry (${roDps.length})</div>`);
      html.push(`<div class="telemetry-grid">${roDps
        .map(
          (dp) => `
          <div class="telemetry-tile">
            <div class="dp-code">${escapeHtml(dp.label)}</div>
            <div class="telemetry-value">${escapeHtml(formatDpValue(dp))}</div>
            <div class="dp-code">${escapeHtml(dp.code)}</div>
          </div>`
        )
        .join("")}</div>`);
    }

    // Demo simulate offline/online toggle
    if (state.config?.mode === "demo") {
      html.push(`
        <div class="dp-control-card">
          <div class="dp-row">
            <div>
              <div class="dp-label">Demo Connectivity Simulator</div>
              <div class="dp-code">Test how the UI handles online / offline devices</div>
            </div>
            <button class="btn btn-secondary btn-sm" id="demoToggleOnlineBtn">${device.online ? "Simulate Offline" : "Bring Online"}</button>
          </div>
        </div>
      `);
    }

    // Raw DP command sender
    html.push(`
      <details class="inspector-box">
        <summary>Send Custom Raw DP Command</summary>
        <form class="raw-cmd-form" id="rawCmdForm">
          <input type="text" id="rawDpCode" placeholder="DP code (e.g. switch_led)" required />
          <input type="text" id="rawDpValue" placeholder='JSON value (e.g. true, 500, "eco")' required />
          <button type="submit" class="btn btn-primary btn-sm" ${!device.online ? "disabled" : ""}>Send</button>
        </form>
      </details>
    `);

    // Collapsible DP Inspector
    html.push(`
      <details class="inspector-box">
        <summary>Live DP Schema &amp; Device Inspector</summary>
        <pre class="inspector-pre">${escapeHtml(JSON.stringify({ id: device.id, category: device.rawCategory, model: device.model, ip: device.ip, online: device.online, dataPoints: device.dataPoints }, null, 2))}</pre>
      </details>
    `);

    $("drawerBody").innerHTML = html.join("");
    bindDrawerEvents(device);
  }

  function renderDpControl(device, dp) {
    const dis = !device.online ? "disabled" : "";
    if (dp.type === "Boolean") {
      const focused = state.focusedDpCode === dp.code ? " dp-focused" : "";
      return `
        <div class="dp-control-card${focused}">
          <div class="dp-row">
            <div>
              <div class="dp-label">${escapeHtml(dp.label)}</div>
              <div class="dp-code">${escapeHtml(dp.code)}</div>
            </div>
            <label class="switch-toggle">
              <input type="checkbox" class="drawer-bool" data-code="${escapeHtml(dp.code)}" ${dp.value ? "checked" : ""} ${dis} />
              <span class="switch-track"></span>
            </label>
          </div>
        </div>`;
    }

    if (dp.type === "Integer") {
      const min = dp.spec?.min ?? 0;
      const max = dp.spec?.max ?? 100;
      const step = dp.spec?.step ?? 1;
      const val = Number(dp.value ?? min);
      return `
        <div class="dp-control-card">
          <div class="dp-row">
            <div>
              <div class="dp-label">${escapeHtml(dp.label)}</div>
              <div class="dp-code">${escapeHtml(dp.code)} · [${min}..${max}]</div>
            </div>
            <span class="dp-val-badge" id="val_${escapeHtml(dp.code)}">${escapeHtml(formatDpValue(dp))}</span>
          </div>
          <div class="inline-slider-row">
            <button class="step-btn drawer-step" data-code="${escapeHtml(dp.code)}" data-dir="-1" ${dis}>−</button>
            <input type="range" class="drawer-range" data-code="${escapeHtml(dp.code)}" min="${min}" max="${max}" step="${step}" value="${val}" ${dis} />
            <button class="step-btn drawer-step" data-code="${escapeHtml(dp.code)}" data-dir="1" ${dis}>+</button>
          </div>
        </div>`;
    }

    if (dp.type === "Enum") {
      const range = dp.spec?.range || [];
      return `
        <div class="dp-control-card">
          <div class="dp-row">
            <div>
              <div class="dp-label">${escapeHtml(dp.label)}</div>
              <div class="dp-code">${escapeHtml(dp.code)}</div>
            </div>
            <span class="dp-val-badge">${escapeHtml(dp.value ?? "--")}</span>
          </div>
          <div class="enum-chips">
            ${range
              .map(
                (opt) =>
                  `<button class="enum-chip ${dp.value === opt ? "active" : ""}" data-enum-code="${escapeHtml(dp.code)}" data-enum-val="${escapeHtml(opt)}" ${dis}>${escapeHtml(opt)}</button>`
              )
              .join("")}
          </div>
        </div>`;
    }

    if (dp.type === "Json" && (dp.spec?.schema === "colour" || dp.code.startsWith("colour_data"))) {
      const hex = tuyaHsvToHex(dp.value);
      return `
        <div class="dp-control-card">
          <div class="dp-row">
            <div>
              <div class="dp-label">${escapeHtml(dp.label)} (RGB / HSV)</div>
              <div class="dp-code">${escapeHtml(dp.code)}</div>
            </div>
            <span class="dp-val-badge">${hex.toUpperCase()}</span>
          </div>
          <div class="color-control-row">
            <input type="color" class="color-input-native drawer-color" data-code="${escapeHtml(dp.code)}" value="${hex}" ${dis} />
            ${COLOR_PRESETS.map(
              (p) => `<button type="button" class="color-swatch" style="background:${p.hex}" title="${p.name}" data-swatch-code="${escapeHtml(dp.code)}" data-swatch-hex="${p.hex}" ${dis}></button>`
            ).join("")}
          </div>
        </div>`;
    }

    // String or generic Json
    const strVal = typeof dp.value === "string" ? dp.value : JSON.stringify(dp.value ?? "");
    return `
      <div class="dp-control-card">
        <div class="dp-row">
          <div>
            <div class="dp-label">${escapeHtml(dp.label)}</div>
            <div class="dp-code">${escapeHtml(dp.code)} (${escapeHtml(dp.type)})</div>
          </div>
        </div>
        <div class="raw-cmd-form" style="margin-top:0;">
          <input type="text" class="drawer-text-input" data-code="${escapeHtml(dp.code)}" value="${escapeHtml(strVal)}" ${dis} />
          <button type="button" class="btn btn-secondary btn-sm drawer-text-send" data-code="${escapeHtml(dp.code)}" ${dis}>Apply</button>
        </div>
      </div>`;
  }

  function bindDrawerEvents(device) {
    const body = $("drawerBody");

    body.querySelectorAll(".drawer-bool").forEach((el) => {
      el.addEventListener("change", () => {
        sendCommands(device.id, [{ code: el.dataset.code, value: el.checked }]);
      });
    });

    body.querySelectorAll(".drawer-range").forEach((el) => {
      const dp = device.dataPoints.find((d) => d.code === el.dataset.code);
      el.addEventListener("pointerdown", () => (state.isDraggingSlider = true));
      el.addEventListener("input", () => {
        const badge = body.querySelector(`#val_${CSS.escape(el.dataset.code)}`);
        if (badge && dp) badge.textContent = formatDpValue(dp, Number(el.value));
      });
      el.addEventListener("change", () => {
        state.isDraggingSlider = false;
        sendCommands(device.id, [{ code: el.dataset.code, value: Number(el.value) }]);
      });
    });

    body.querySelectorAll(".drawer-step").forEach((btn) => {
      btn.addEventListener("click", () => {
        const dp = device.dataPoints.find((d) => d.code === btn.dataset.code);
        if (!dp) return;
        const step = Number(dp.spec?.step || 1);
        const min = Number(dp.spec?.min ?? 0);
        const max = Number(dp.spec?.max ?? 100);
        const next = Math.max(min, Math.min(max, Number(dp.value ?? min) + Number(btn.dataset.dir) * step));
        sendCommands(device.id, [{ code: dp.code, value: next }]);
      });
    });

    body.querySelectorAll("[data-enum-code]").forEach((btn) => {
      btn.addEventListener("click", () => {
        sendCommands(device.id, [{ code: btn.dataset.enumCode, value: btn.dataset.enumVal }]);
      });
    });

    const applyColor = (code, hex) => {
      const hsv = hexToTuyaHsv(hex);
      const cmds = [];
      if (device.dataPoints.some((d) => d.code === "work_mode")) {
        cmds.push({ code: "work_mode", value: "colour" });
      }
      cmds.push({ code, value: JSON.stringify(hsv) });
      sendCommands(device.id, cmds, `Color ${hex.toUpperCase()}`);
    };

    body.querySelectorAll(".drawer-color").forEach((input) => {
      input.addEventListener("change", () => applyColor(input.dataset.code, input.value));
    });

    body.querySelectorAll("[data-swatch-code]").forEach((btn) => {
      btn.addEventListener("click", () => applyColor(btn.dataset.swatchCode, btn.dataset.swatchHex));
    });

    body.querySelectorAll(".drawer-text-send").forEach((btn) => {
      btn.addEventListener("click", () => {
        const input = body.querySelector(`.drawer-text-input[data-code="${CSS.escape(btn.dataset.code)}"]`);
        if (!input) return;
        sendCommands(device.id, [{ code: btn.dataset.code, value: input.value }]);
      });
    });

    const rawForm = $("rawCmdForm");
    if (rawForm) {
      rawForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const code = $("rawDpCode").value.trim();
        const rawVal = $("rawDpValue").value.trim();
        let parsed = rawVal;
        try { parsed = JSON.parse(rawVal); } catch {}
        sendCommands(device.id, [{ code, value: parsed }], `Sent ${code}`);
      });
    }

    const demoOnlineBtn = $("demoToggleOnlineBtn");
    if (demoOnlineBtn) {
      demoOnlineBtn.addEventListener("click", async () => {
        const res = await api(`/api/demo/toggle-online/${encodeURIComponent(device.id)}`, { method: "POST" });
        if (res.ok) {
          toast(`${device.name} is now ${res.device.online ? "online" : "offline"}`, "ok");
          await refreshDevices(true);
        }
      });
    }
  }

  // ==========================================================================
  // Settings Modal (Home Assistant-style QR Login / Cloud API / Demo Mode)
  // ==========================================================================
  function stopQrPolling() {
    if (state.qrPollTimer) {
      clearInterval(state.qrPollTimer);
      state.qrPollTimer = null;
    }
    if (state.qrCountdownTimer) {
      clearInterval(state.qrCountdownTimer);
      state.qrCountdownTimer = null;
    }
    state.qrToken = "";
  }

  function renderSharingStatusCard() {
    const connected = Boolean(state.config?.sharingConnected);
    $("sharingConnectedCard").hidden = !connected;
    if (connected) {
      const user = state.config.sharingUsername || state.config.sharingUid || "Smart Life User";
      const ep = state.config.sharingEndpoint || "apigw.iotbing.com";
      $("sharingAccountMeta").textContent = `${user} · ${ep}`;
      $("useSharingBtn").hidden = state.config.mode === "sharing";
    }
  }

  function openSettingsModal() {
    if (!state.config) return;
    stopQrPolling();
    // Default to QR Login tab when in demo mode so connecting real devices is 1 click away
    state.modalMode = state.config.mode === "cloud" ? "cloud" : "sharing";
    syncModalModeButtons();
    renderSharingStatusCard();

    $("qrUserCodeInput").value = state.config.sharingUserCode || "";
    $("qrStage").hidden = true;
    $("qrStatusBox").hidden = true;

    $("cfgRegion").value = state.config.region || "eu";
    $("cfgUid").value = state.config.uid || "";
    $("cfgAccessId").value = state.config.accessId || "";
    $("cfgAccessSecret").value = "";
    $("secretHint").textContent = state.config.hasSecret
      ? "A saved Access Secret is stored locally. Leave blank to keep it."
      : "";
    $("testResultBox").hidden = true;
    $("settingsModal").hidden = false;
  }

  function closeSettingsModal() {
    stopQrPolling();
    $("settingsModal").hidden = true;
  }

  function syncModalModeButtons() {
    $("optModeSharing").classList.toggle("active", state.modalMode === "sharing");
    $("optModeCloud").classList.toggle("active", state.modalMode === "cloud");
    $("optModeDemo").classList.toggle("active", state.modalMode === "demo");
    $("panelSharing").hidden = state.modalMode !== "sharing";
    $("panelCloud").hidden = state.modalMode !== "cloud";
    $("panelDemo").hidden = state.modalMode !== "demo";
    if (state.modalMode !== "sharing") stopQrPolling();
  }

  function setQrStatus(type, text) {
    const box = $("qrStatusBox");
    if (!text) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    box.className = `test-result ${type || ""}`;
    box.textContent = text;
  }

  async function startQrLoginFlow(e) {
    if (e) e.preventDefault();
    const userCode = $("qrUserCodeInput").value.trim();
    if (!userCode) {
      setQrStatus("err", "Please enter your Smart Life / Tuya Smart User Code first.");
      return;
    }

    stopQrPolling();
    $("qrStage").hidden = true;
    $("generateQrBtn").disabled = true;
    setQrStatus("", "Requesting QR login token from Tuya (apigw.iotbing.com)...");

    const res = await api("/api/tuya-qr/start", {
      method: "POST",
      body: JSON.stringify({ userCode }),
    });
    $("generateQrBtn").disabled = false;

    if (!res.ok) {
      setQrStatus("err", `✕ ${res.error || "Could not generate QR code."}`);
      return;
    }

    setQrStatus("", "");
    state.qrToken = res.qrToken;
    state.qrUserCode = res.userCode;
    state.qrExpiresAt = Date.now() + (res.expiresInSec || 180) * 1000;

    // Render crisp SVG QR code locally (never sends token to third-party servers)
    try {
      $("qrSvgWrap").innerHTML = window.TuyaQrCode.toSvg(res.qrPayload, 210);
    } catch (err) {
      setQrStatus("err", `QR rendering error: ${err.message}`);
      return;
    }

    $("qrStage").hidden = false;
    updateQrCountdown();
    state.qrCountdownTimer = setInterval(updateQrCountdown, 1000);
    // Match Home Assistant's official Tuya flow: do NOT auto-poll before the user scans & confirms.
  }

  function updateQrCountdown() {
    const rem = Math.max(0, Math.ceil((state.qrExpiresAt - Date.now()) / 1000));
    if (rem <= 0) {
      stopQrPolling();
      setQrStatus("err", "QR code timer reached 0s. Click Regenerate QR Code if scanning no longer works.");
      return;
    }
    $("qrPollText").textContent = `QR ready — scan & confirm in app (${rem}s)`;
  }

  async function pollQrLoginStatus() {
    if (!state.qrToken) return;
    $("checkQrNowBtn").disabled = true;
    setQrStatus("", "Checking login confirmation with Tuya...");
    const res = await api("/api/tuya-qr/poll", {
      method: "POST",
      body: JSON.stringify({ qrToken: state.qrToken, userCode: state.qrUserCode }),
    });
    $("checkQrNowBtn").disabled = false;

    if (res.ok && res.status === "confirmed") {
      stopQrPolling();
      state.config = res.config;
      updateModeBadge();
      renderSharingStatusCard();
      $("qrStage").hidden = true;
      setQrStatus("ok", `✓ Signed in as ${res.account?.username || "Tuya User"}! Loading your devices...`);
      toast("Connected to your Tuya / Smart Life account!", "ok");
      state.selectedHomeId = "";
      setTimeout(async () => {
        closeSettingsModal();
        await loadHomesAndDevices();
      }, 650);
      return;
    }

    if (!res.ok) {
      setQrStatus("err", `✕ ${res.error || "Could not verify login."}`);
      return;
    }

    // Keep QR code visible so user can confirm on phone and click again (or regenerate)
    const codePart = res.tuyaCode ? ` [${res.tuyaCode}]` : "";
    setQrStatus(
      "err",
      `Not confirmed yet${codePart}: ${res.message || "Please tap Confirm Login in Smart Life / Tuya Smart, then click Complete Login again (or Regenerate QR Code if expired)."}`
    );
  }

  async function useExistingSharingSession() {
    const res = await api("/api/config", { method: "POST", body: JSON.stringify({ mode: "sharing" }) });
    if (!res.ok) return toast(res.error || "Failed to switch mode", "err");
    state.config = res.config;
    updateModeBadge();
    closeSettingsModal();
    toast("Switched to Smart Life / Tuya QR account", "ok");
    state.selectedHomeId = "";
    await loadHomesAndDevices();
  }

  async function logoutSharingSession() {
    const res = await api("/api/tuya-qr/logout", { method: "POST", body: JSON.stringify({}) });
    if (!res.ok) return toast(res.error || "Sign out failed", "err");
    state.config = res.config;
    updateModeBadge();
    renderSharingStatusCard();
    toast("Signed out of Smart Life / Tuya account", "ok");
    state.selectedHomeId = "";
    await loadHomesAndDevices();
  }

  async function switchToDemoMode() {
    const res = await api("/api/config", { method: "POST", body: JSON.stringify({ mode: "demo" }) });
    if (!res.ok) return toast(res.error || "Failed to switch mode", "err");
    state.config = res.config;
    updateModeBadge();
    closeSettingsModal();
    toast("Switched to Interactive Demo Mode", "ok");
    state.selectedHomeId = "";
    await loadHomesAndDevices();
  }

  async function testCloudConnection() {
    const box = $("testResultBox");
    box.hidden = false;
    box.className = "test-result";
    box.textContent = "Connecting to Tuya IoT Cloud...";

    const res = await api("/api/test-connection", {
      method: "POST",
      body: JSON.stringify({
        region: $("cfgRegion").value,
        accessId: $("cfgAccessId").value.trim(),
        accessSecret: $("cfgAccessSecret").value.trim(),
        uid: $("cfgUid").value.trim(),
      }),
    });

    if (res.ok) {
      box.className = "test-result ok";
      box.textContent = `✓ ${res.message} (${res.latencyMs} ms · ${res.regionUrl})`;
    } else {
      box.className = "test-result err";
      box.textContent = `✕ ${res.error || "Connection failed"}`;
    }
  }

  async function saveSettings(e) {
    e.preventDefault();
    const payload = {
      mode: "cloud",
      region: $("cfgRegion").value,
      accessId: $("cfgAccessId").value.trim(),
      accessSecret: $("cfgAccessSecret").value.trim(),
      uid: $("cfgUid").value.trim(),
    };
    const res = await api("/api/config", { method: "POST", body: JSON.stringify(payload) });
    if (!res.ok) {
      toast(res.error || "Failed to save settings", "err");
      return;
    }
    state.config = res.config;
    updateModeBadge();
    closeSettingsModal();
    toast(`Switched to Tuya Cloud (${state.config.region.toUpperCase()})`, "ok");
    state.selectedHomeId = "";
    await loadHomesAndDevices();
  }

  // ==========================================================================
  // Custom Scene Modal
  // ==========================================================================
  function openSceneModal() {
    $("sceneNameInput").value = "";
    $("sceneDescInput").value = "";
    $("sceneActionsList").innerHTML = "";
    addSceneActionRow();
    $("sceneModal").hidden = false;
  }

  function addSceneActionRow() {
    const row = document.createElement("div");
    row.className = "scene-action-row";
    const devOpts = state.devices
      .map((d) => `<option value="${escapeHtml(d.id)}">${escapeHtml(d.name)}</option>`)
      .join("");
    row.innerHTML = `
      <select class="sc-dev">${devOpts}</select>
      <input type="text" class="sc-code" placeholder="DP code (e.g. switch_led)" value="switch_led" required />
      <input type="text" class="sc-val" placeholder="Value (true/false/500)" value="true" required />
      <button type="button" class="icon-btn sc-rm" title="Remove">✕</button>
    `;
    const devSel = row.querySelector(".sc-dev");
    const codeInp = row.querySelector(".sc-code");
    const syncDefaultCode = () => {
      const dev = state.devices.find((d) => d.id === devSel.value);
      const p = dev ? getPowerDp(dev) || (dev.dataPoints || []).find((x) => x.mode === "rw") : null;
      if (p) codeInp.value = p.code;
    };
    devSel.addEventListener("change", syncDefaultCode);
    syncDefaultCode();
    row.querySelector(".sc-rm").addEventListener("click", () => row.remove());
    $("sceneActionsList").appendChild(row);
  }

  async function saveNewScene(e) {
    e.preventDefault();
    const actions = [];
    $("sceneActionsList").querySelectorAll(".scene-action-row").forEach((row) => {
      const deviceId = row.querySelector(".sc-dev").value;
      const code = row.querySelector(".sc-code").value.trim();
      const rawVal = row.querySelector(".sc-val").value.trim();
      let value = rawVal;
      try { value = JSON.parse(rawVal); } catch {}
      if (deviceId && code) actions.push({ deviceId, code, value });
    });

    const res = await api("/api/scenes", {
      method: "POST",
      body: JSON.stringify({
        name: $("sceneNameInput").value.trim(),
        description: $("sceneDescInput").value.trim(),
        actions,
      }),
    });
    if (res.ok) {
      state.scenes = res.scenes || state.scenes;
      renderScenes();
      $("sceneModal").hidden = true;
      toast(`Scene "${res.scene.name}" created`, "ok");
    } else {
      toast(res.error || "Could not save scene", "err");
    }
  }

  // ==========================================================================
  // Activity Log Modal
  // ==========================================================================
  function renderLogs() {
    const list = $("logList");
    if (!state.logs.length) {
      list.innerHTML = `<div class="empty-state" style="padding:26px;">No commands sent yet in this session. Toggle a device or run a scene!</div>`;
      return;
    }
    list.innerHTML = state.logs
      .map(
        (l) => `
        <div class="log-item">
          <div class="log-item-top">
            <div><strong>${escapeHtml(l.device)}</strong> <span style="color:var(--text-dim);">· ${escapeHtml(l.time)} · ${l.latencyMs}ms</span></div>
            <span class="log-badge ${l.ok ? "ok" : "err"}">${l.ok ? "OK" : "ERROR"}</span>
          </div>
          <div style="color:var(--cyan);">${escapeHtml(l.payload)}</div>
          ${l.error ? `<div style="color:var(--red);">${escapeHtml(l.error)}</div>` : ""}
        </div>`
      )
      .join("");
  }

  // ==========================================================================
  // Polling & Theme
  // ==========================================================================
  function restartPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    if (state.pollIntervalMs > 0) {
      state.pollTimer = setInterval(() => refreshDevices(true), state.pollIntervalMs);
    }
  }

  function initTheme() {
    const saved = localStorage.getItem("tuya_web_theme") || "dark";
    document.documentElement.setAttribute("data-theme", saved);
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("tuya_web_theme", next);
  }

  // ==========================================================================
  // Global Event Delegation
  // ==========================================================================
  function bindEvents() {
    $("modeBadgeBtn").addEventListener("click", openSettingsModal);
    $("openSettingsBtn").addEventListener("click", openSettingsModal);
    $("bannerConnectBtn").addEventListener("click", openSettingsModal);
    $("errorFixBtn").addEventListener("click", openSettingsModal);
    $("closeSettingsBtn").addEventListener("click", closeSettingsModal);
    $("cancelSettingsBtn").addEventListener("click", closeSettingsModal);
    $("closeSharingCancelBtn").addEventListener("click", closeSettingsModal);
    $("cancelDemoBtn").addEventListener("click", closeSettingsModal);
    $("optModeSharing").addEventListener("click", () => { state.modalMode = "sharing"; syncModalModeButtons(); });
    $("optModeDemo").addEventListener("click", () => { state.modalMode = "demo"; syncModalModeButtons(); });
    $("optModeCloud").addEventListener("click", () => { state.modalMode = "cloud"; syncModalModeButtons(); });
    $("qrStartForm").addEventListener("submit", startQrLoginFlow);
    $("checkQrNowBtn").addEventListener("click", () => pollQrLoginStatus());
    $("regenQrBtn").addEventListener("click", () => startQrLoginFlow());
    $("stopQrBtn").addEventListener("click", () => { stopQrPolling(); $("qrStage").hidden = true; setQrStatus("", ""); });
    $("useSharingBtn").addEventListener("click", useExistingSharingSession);
    $("logoutSharingBtn").addEventListener("click", logoutSharingSession);
    $("enableDemoBtn").addEventListener("click", switchToDemoMode);
    $("testConnBtn").addEventListener("click", testCloudConnection);
    $("settingsForm").addEventListener("submit", saveSettings);

    $("themeBtn").addEventListener("click", toggleTheme);
    $("refreshBtn").addEventListener("click", () => refreshDevices(false));

    $("homeSelect").addEventListener("change", (e) => {
      state.selectedHomeId = e.target.value;
      refreshDevices(false);
    });

    $("pollSelect").addEventListener("change", (e) => {
      state.pollIntervalMs = Number(e.target.value);
      restartPolling();
      api("/api/config", { method: "POST", body: JSON.stringify({ pollIntervalMs: state.pollIntervalMs }) });
    });

    $("searchInput").addEventListener("input", (e) => {
      state.search = e.target.value;
      renderDevices();
    });

    $("roomFilters").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-room]");
      if (!btn) return;
      state.roomFilter = btn.dataset.room;
      renderFilters();
      renderDevices();
    });

    $("categoryFilters").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-cat]");
      if (!btn) return;
      state.categoryFilter = btn.dataset.cat;
      renderFilters();
      renderDevices();
    });

    // Device Grid delegation
    $("devicesGrid").addEventListener("click", (e) => {
      const powerBtn = e.target.closest("[data-power-dev]");
      if (powerBtn) {
        e.stopPropagation();
        const dev = state.devices.find((d) => d.id === powerBtn.dataset.powerDev);
        if (!dev) return;
        const dp = (dev.dataPoints || []).find((p) => p.code === powerBtn.dataset.powerCode);
        const nextVal = dp ? !dp.value : true;
        sendCommands(dev.id, [{ code: powerBtn.dataset.powerCode, value: nextVal }], nextVal ? "Turned ON" : "Turned OFF");
        return;
      }

      const stepBtn = e.target.closest("[data-step-dev]");
      if (stepBtn) {
        e.stopPropagation();
        const dev = state.devices.find((d) => d.id === stepBtn.dataset.stepDev);
        const dp = dev?.dataPoints.find((p) => p.code === stepBtn.dataset.stepCode);
        if (!dp) return;
        const step = Number(dp.spec?.step || 5);
        const min = Number(dp.spec?.min ?? 160);
        const max = Number(dp.spec?.max ?? 300);
        const next = Math.max(min, Math.min(max, Number(dp.value ?? min) + Number(stepBtn.dataset.stepDir) * step));
        sendCommands(dev.id, [{ code: dp.code, value: next }]);
        return;
      }

      if (e.target.closest("[data-no-drawer]")) return;
      const card = e.target.closest(".device-card");
      if (card) openDrawer(card.dataset.deviceId, card.dataset.focusDp || null);
    });

    $("devicesGrid").addEventListener("pointerdown", (e) => {
      if (e.target.classList.contains("card-range")) state.isDraggingSlider = true;
    });

    $("devicesGrid").addEventListener("change", (e) => {
      if (e.target.classList.contains("card-range")) {
        state.isDraggingSlider = false;
        sendCommands(e.target.dataset.dev, [{ code: e.target.dataset.code, value: Number(e.target.value) }]);
      }
    });

    // Scenes
    $("newSceneBtn").addEventListener("click", openSceneModal);
    $("closeSceneModalBtn").addEventListener("click", () => ($("sceneModal").hidden = true));
    $("cancelSceneBtn").addEventListener("click", () => ($("sceneModal").hidden = true));
    $("addSceneActionBtn").addEventListener("click", addSceneActionRow);
    $("sceneForm").addEventListener("submit", saveNewScene);

    $("scenesGrid").addEventListener("click", async (e) => {
      const delBtn = e.target.closest("[data-del-scene]");
      if (delBtn) {
        e.stopPropagation();
        const res = await api(`/api/scenes/${encodeURIComponent(delBtn.dataset.delScene)}`, { method: "DELETE" });
        if (res.ok) {
          state.scenes = res.scenes || [];
          renderScenes();
          toast("Scene removed", "ok");
        }
        return;
      }
      const card = e.target.closest("[data-run-scene]");
      if (!card) return;
      const res = await api(`/api/scenes/${encodeURIComponent(card.dataset.runScene)}/run`, { method: "POST" });
      if (res.ok) {
        addLog({ ok: true, device: `Scene: ${res.scene}`, payload: JSON.stringify(res.results), latencyMs: 30 });
        toast(`Executed scene: ${res.scene}`, "ok");
        await refreshDevices(true);
      } else {
        toast(res.error || "Scene failed", "err");
      }
    });

    // Quick actions
    $("allLightsOffBtn").addEventListener("click", async () => {
      const lights = state.devices.filter((d) => d.category === "light" && d.online);
      if (!lights.length) return toast("No online lights in this home", "err");
      for (const l of lights) {
        const channels = getChannelSwitchDps(l);
        if (channels.length >= 2) {
          const cmds = channels.filter((c) => c.value).map((c) => ({ code: c.code, value: false }));
          if (cmds.length) await sendCommands(l.id, cmds);
        } else {
          const p = getPowerDp(l);
          if (p && p.value) await sendCommands(l.id, [{ code: p.code, value: false }]);
        }
      }
      toast("Turned off all online lights", "ok");
    });

    $("resetDemoBtn").addEventListener("click", async () => {
      const res = await api("/api/demo/reset", { method: "POST" });
      if (res.ok) {
        toast("Demo devices restored to defaults", "ok");
        await refreshDevices(false);
      }
    });

    // Drawer
    $("closeDrawerBtn").addEventListener("click", closeDrawer);
    $("drawerBackdrop").addEventListener("click", closeDrawer);
    $("drawerRefreshBtn").addEventListener("click", async () => {
      if (!state.selectedDeviceId) return;
      const res = await api(`/api/devices/${encodeURIComponent(state.selectedDeviceId)}`);
      if (res.ok && res.device) {
        const idx = state.devices.findIndex((d) => d.id === res.device.id);
        if (idx >= 0) state.devices[idx] = res.device;
        renderAll();
        toast("Device status refreshed", "ok");
      }
    });

    // Log Modal
    $("openLogBtn").addEventListener("click", () => { renderLogs(); $("logModal").hidden = false; });
    $("closeLogBtn").addEventListener("click", () => ($("logModal").hidden = true));
    $("clearLogBtn").addEventListener("click", () => { state.logs = []; $("logCountBadge").textContent = "0"; renderLogs(); });

    // Close on Escape
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeDrawer();
        closeSettingsModal();
        $("sceneModal").hidden = true;
        $("logModal").hidden = true;
      }
    });
  }

  initTheme();
  bindEvents();
  loadInitial();
})();
