#!/usr/bin/env node
/**
 * Tuya Smart Home Web Server (Zero-Dependency Node.js 18+ version)
 * Provides the exact same REST API and Tuya IoT Cloud HMAC-SHA256 proxy as server.ps1
 * for cross-platform deployment (Windows, macOS, Linux, Raspberry Pi, Docker).
 */

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ROOT_DIR = __dirname;
const PUBLIC_DIR = path.join(ROOT_DIR, "public");
const CONFIG_FILE = path.join(ROOT_DIR, "config.local.json");
const SCENES_FILE = path.join(ROOT_DIR, "scenes.local.json");
const ENV_FILE = path.join(ROOT_DIR, ".env");

const REGION_HOSTS = {
  eu: "https://openapi.tuyaeu.com",
  we: "https://openapi-weaz.tuyaeu.com",
  us: "https://openapi.tuyaus.com",
  ea: "https://openapi-ueaz.tuyaus.com",
  cn: "https://openapi.tuyacn.com",
  in: "https://openapi.tuyain.com",
  sg: "https://openapi-sg.iotbing.com",
};

function parsePort() {
  const idx = process.argv.indexOf("--port");
  if (idx !== -1 && process.argv[idx + 1]) return Number(process.argv[idx + 1]) || 8787;
  return Number(process.env.PORT) || 8787;
}

function loadDotEnv() {
  const map = {};
  if (fs.existsSync(ENV_FILE)) {
    const lines = fs.readFileSync(ENV_FILE, "utf8").split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      if (eq > 0) {
        const k = trimmed.slice(0, eq).trim();
        const v = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
        map[k] = v;
      }
    }
  }
  return map;
}

const SHARING_GATEWAY = "https://apigw.iotbing.com";
const DEFAULT_SHARING_CLIENT_ID = "HA_3y9q4ak7g4ephrvke";
const DEFAULT_SHARING_SCHEMA = "haauthorize";

function loadConfig() {
  const env = loadDotEnv();
  const cfg = {
    mode: "demo",
    region: process.env.TUYA_REGION || env.TUYA_REGION || "eu",
    accessId: process.env.TUYA_ACCESS_ID || env.TUYA_ACCESS_ID || "",
    accessSecret: process.env.TUYA_ACCESS_SECRET || env.TUYA_ACCESS_SECRET || "",
    uid: process.env.TUYA_UID || env.TUYA_UID || "",
    pollIntervalMs: 10000,
    sharingClientId: process.env.TUYA_SHARING_CLIENT_ID || env.TUYA_SHARING_CLIENT_ID || DEFAULT_SHARING_CLIENT_ID,
    sharingSchema: process.env.TUYA_SHARING_SCHEMA || env.TUYA_SHARING_SCHEMA || DEFAULT_SHARING_SCHEMA,
    sharingUserCode: "",
    sharingEndpoint: "",
    sharingAccessToken: "",
    sharingRefreshToken: "",
    sharingSecret: "",
    sharingExpiresAt: 0,
    sharingTerminalId: "",
    sharingUid: "",
    sharingUsername: "",
  };
  if (
    cfg.accessId &&
    cfg.accessSecret &&
    cfg.accessId !== "your_access_id_here" &&
    cfg.accessSecret !== "your_access_secret_here"
  ) {
    cfg.mode = "cloud";
  }
  if (fs.existsSync(CONFIG_FILE)) {
    try {
      const saved = JSON.parse(fs.readFileSync(CONFIG_FILE, "utf8"));
      Object.assign(cfg, saved);
    } catch (e) {
      console.warn("Failed to parse config.local.json:", e.message);
    }
  }
  return cfg;
}

function saveConfig(cfg) {
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(cfg, null, 2), "utf8");
}

function maskId(val) {
  if (!val) return "";
  if (val.length <= 6) return "*".repeat(val.length);
  return val.slice(0, 4) + "*".repeat(val.length - 6) + val.slice(-2);
}

function publicConfig(cfg) {
  const cloudConfigured = Boolean(cfg.accessId && cfg.accessSecret);
  const sharingConnected = Boolean(cfg.sharingAccessToken && cfg.sharingRefreshToken && cfg.sharingEndpoint);
  return {
    mode: cfg.mode,
    region: cfg.region,
    regionUrl: REGION_HOSTS[cfg.region] || REGION_HOSTS.eu,
    accessId: cfg.accessId,
    accessIdMasked: maskId(cfg.accessId),
    hasSecret: Boolean(cfg.accessSecret),
    uid: cfg.uid,
    pollIntervalMs: cfg.pollIntervalMs,
    configured: cloudConfigured || sharingConnected,
    cloudConfigured,
    sharingConnected,
    sharingUserCode: cfg.sharingUserCode || "",
    sharingEndpoint: cfg.sharingEndpoint || "",
    sharingUsername: cfg.sharingUsername || "",
    sharingUid: cfg.sharingUid || "",
    sharingClientId: cfg.sharingClientId || DEFAULT_SHARING_CLIENT_ID,
  };
}

let config = loadConfig();
const tokenCache = { accessToken: null, expiresAt: 0, cacheKey: "" };
const specCache = new Map();

// ============================================================================
// Demo Simulator
// ============================================================================

function createDemoState() {
  return {
    homes: [
      { id: "1001", name: "My Smart Home", geoName: "Main Residence" },
      { id: "1002", name: "Office Studio", geoName: "Workspace" },
    ],
    devices: {
      demo_bulb_01: {
        id: "demo_bulb_01",
        name: "Living Room Bulb",
        category: "light",
        rawCategory: "dj",
        productName: "Smart RGBCW Bulb E27",
        online: true,
        room: "Living Room",
        homeId: "1001",
        model: "TY-RGBCW-12W",
        ip: "192.168.1.41",
        dataPoints: [
          { code: "switch_led", label: "Power", type: "Boolean", mode: "rw", value: true, spec: {} },
          { code: "work_mode", label: "Mode", type: "Enum", mode: "rw", value: "white", spec: { range: ["white", "colour", "scene", "music"] } },
          { code: "bright_value_v2", label: "Brightness", type: "Integer", mode: "rw", value: 750, spec: { min: 10, max: 1000, step: 10, scale: 1, unit: "%" } },
          { code: "temp_value_v2", label: "Color Temp", type: "Integer", mode: "rw", value: 420, spec: { min: 0, max: 1000, step: 10, scale: 0, unit: "K" } },
          { code: "colour_data_v2", label: "Color", type: "Json", mode: "rw", value: '{"h":205,"s":820,"v":950}', spec: { schema: "colour" } },
          { code: "countdown_1", label: "Countdown Timer", type: "Integer", mode: "rw", value: 0, spec: { min: 0, max: 86400, step: 60, scale: 0, unit: "s" } },
        ],
      },
      demo_plug_02: {
        id: "demo_plug_02",
        name: "Coffee Maker Plug",
        category: "plug",
        rawCategory: "cz",
        productName: "16A Energy Monitoring Plug",
        online: true,
        room: "Kitchen",
        homeId: "1001",
        model: "TY-PLUG-16A",
        ip: "192.168.1.42",
        dataPoints: [
          { code: "switch_1", label: "Socket Power", type: "Boolean", mode: "rw", value: true, spec: {} },
          { code: "cur_power", label: "Live Power", type: "Integer", mode: "ro", value: 1245, spec: { min: 0, max: 50000, step: 1, scale: 1, unit: "W" } },
          { code: "cur_voltage", label: "Voltage", type: "Integer", mode: "ro", value: 2304, spec: { min: 0, max: 5000, step: 1, scale: 1, unit: "V" } },
          { code: "cur_current", label: "Current", type: "Integer", mode: "ro", value: 540, spec: { min: 0, max: 20000, step: 1, scale: 0, unit: "mA" } },
          { code: "relay_status", label: "Power-On State", type: "Enum", mode: "rw", value: "memory", spec: { range: ["off", "on", "memory"] } },
        ],
      },
      demo_ac_03: {
        id: "demo_ac_03",
        name: "Bedroom Thermostat",
        category: "climate",
        rawCategory: "wk",
        productName: "Smart Wi-Fi Thermostat",
        online: true,
        room: "Bedroom",
        homeId: "1001",
        model: "TY-THERM-PRO",
        ip: "192.168.1.43",
        dataPoints: [
          { code: "switch", label: "Power", type: "Boolean", mode: "rw", value: true, spec: {} },
          { code: "temp_set", label: "Target Temp", type: "Integer", mode: "rw", value: 220, spec: { min: 160, max: 300, step: 5, scale: 1, unit: "°C" } },
          { code: "temp_current", label: "Current Temp", type: "Integer", mode: "ro", value: 234, spec: { min: 0, max: 500, step: 1, scale: 1, unit: "°C" } },
          { code: "mode", label: "HVAC Mode", type: "Enum", mode: "rw", value: "cool", spec: { range: ["auto", "cool", "heat", "eco"] } },
          { code: "fan_speed_enum", label: "Fan Speed", type: "Enum", mode: "rw", value: "auto", spec: { range: ["low", "mid", "high", "auto"] } },
        ],
      },
      demo_sensor_04: {
        id: "demo_sensor_04",
        name: "Balcony Climate Sensor",
        category: "sensor",
        rawCategory: "wsdcg",
        productName: "Zigbee Temp & Humidity Sensor",
        online: true,
        room: "Balcony",
        homeId: "1001",
        model: "TY-TH-02",
        ip: "Zigbee Hub",
        dataPoints: [
          { code: "va_temperature", label: "Temperature", type: "Integer", mode: "ro", value: 216, spec: { min: -200, max: 600, step: 1, scale: 1, unit: "°C" } },
          { code: "va_humidity", label: "Humidity", type: "Integer", mode: "ro", value: 54, spec: { min: 0, max: 100, step: 1, scale: 0, unit: "%" } },
          { code: "battery_percentage", label: "Battery", type: "Integer", mode: "ro", value: 88, spec: { min: 0, max: 100, step: 1, scale: 0, unit: "%" } },
        ],
      },
      demo_curtain_05: {
        id: "demo_curtain_05",
        name: "Living Room Blinds",
        category: "curtain",
        rawCategory: "cl",
        productName: "Smart Curtain Motor",
        online: true,
        room: "Living Room",
        homeId: "1001",
        model: "TY-BLIND-M1",
        ip: "192.168.1.45",
        dataPoints: [
          { code: "control", label: "Motor Control", type: "Enum", mode: "rw", value: "stop", spec: { range: ["open", "stop", "close"] } },
          { code: "percent_control", label: "Open Position", type: "Integer", mode: "rw", value: 65, spec: { min: 0, max: 100, step: 5, scale: 0, unit: "%" } },
          { code: "percent_state", label: "Current Position", type: "Integer", mode: "ro", value: 65, spec: { min: 0, max: 100, step: 1, scale: 0, unit: "%" } },
        ],
      },
      demo_switch_06: {
        id: "demo_switch_06",
        name: "Porch Wall Switch",
        category: "switch",
        rawCategory: "kg",
        productName: "2-Gang Touch Wall Switch",
        online: false,
        room: "Entryway",
        homeId: "1001",
        model: "TY-SW2-EU",
        ip: "192.168.1.46",
        dataPoints: [
          { code: "switch_1", label: "Porch Light", type: "Boolean", mode: "rw", value: false, spec: {} },
          { code: "switch_2", label: "Pathway Light", type: "Boolean", mode: "rw", value: false, spec: {} },
        ],
      },
      demo_office_01: {
        id: "demo_office_01",
        name: "Desk LED Strip",
        category: "light",
        rawCategory: "dd",
        productName: "Addressable RGBIC Desk Strip",
        online: true,
        room: "Desk",
        homeId: "1002",
        model: "TY-STRIP-5M",
        ip: "192.168.1.61",
        dataPoints: [
          { code: "switch_led", label: "Power", type: "Boolean", mode: "rw", value: true, spec: {} },
          { code: "work_mode", label: "Mode", type: "Enum", mode: "rw", value: "colour", spec: { range: ["white", "colour", "scene", "music"] } },
          { code: "bright_value_v2", label: "Brightness", type: "Integer", mode: "rw", value: 680, spec: { min: 10, max: 1000, step: 10, scale: 1, unit: "%" } },
          { code: "colour_data_v2", label: "Color", type: "Json", mode: "rw", value: '{"h":265,"s":880,"v":920}', spec: { schema: "colour" } },
        ],
      },
      demo_office_02: {
        id: "demo_office_02",
        name: "Studio Air Purifier",
        category: "climate",
        rawCategory: "kj",
        productName: "HEPA Smart Air Purifier",
        online: true,
        room: "Studio",
        homeId: "1002",
        model: "TY-AIR-PRO",
        ip: "192.168.1.62",
        dataPoints: [
          { code: "switch", label: "Power", type: "Boolean", mode: "rw", value: true, spec: {} },
          { code: "mode", label: "Purifier Mode", type: "Enum", mode: "rw", value: "auto", spec: { range: ["auto", "sleep", "turbo", "manual"] } },
          { code: "pm25", label: "PM2.5 Air Quality", type: "Integer", mode: "ro", value: 14, spec: { min: 0, max: 500, step: 1, scale: 0, unit: "µg/m³" } },
          { code: "filter_life", label: "Filter Remaining", type: "Integer", mode: "ro", value: 82, spec: { min: 0, max: 100, step: 1, scale: 0, unit: "%" } },
          { code: "child_lock", label: "Child Lock", type: "Boolean", mode: "rw", value: false, spec: {} },
        ],
      },
    },
  };
}

let demoState = createDemoState();

function defaultScenes() {
  return [
    {
      id: "scene_movie",
      name: "Movie Night",
      icon: "film",
      description: "Dim living room bulb to cinema purple & close blinds",
      actions: [
        { deviceId: "demo_bulb_01", code: "switch_led", value: true },
        { deviceId: "demo_bulb_01", code: "work_mode", value: "colour" },
        { deviceId: "demo_bulb_01", code: "bright_value_v2", value: 220 },
        { deviceId: "demo_bulb_01", code: "colour_data_v2", value: '{"h":270,"s":900,"v":650}' },
        { deviceId: "demo_curtain_05", code: "percent_control", value: 0 },
      ],
    },
    {
      id: "scene_morning",
      name: "Good Morning",
      icon: "sun",
      description: "Open blinds, turn on coffee maker & bright warm lighting",
      actions: [
        { deviceId: "demo_bulb_01", code: "switch_led", value: true },
        { deviceId: "demo_bulb_01", code: "work_mode", value: "white" },
        { deviceId: "demo_bulb_01", code: "bright_value_v2", value: 900 },
        { deviceId: "demo_plug_02", code: "switch_1", value: true },
        { deviceId: "demo_curtain_05", code: "percent_control", value: 100 },
      ],
    },
    {
      id: "scene_all_off",
      name: "Goodnight / All Off",
      icon: "moon",
      description: "Power down lights, coffee plug, and set eco climate",
      actions: [
        { deviceId: "demo_bulb_01", code: "switch_led", value: false },
        { deviceId: "demo_plug_02", code: "switch_1", value: false },
        { deviceId: "demo_ac_03", code: "mode", value: "eco" },
        { deviceId: "demo_office_01", code: "switch_led", value: false },
      ],
    },
  ];
}

function loadScenes() {
  if (fs.existsSync(SCENES_FILE)) {
    try {
      return JSON.parse(fs.readFileSync(SCENES_FILE, "utf8"));
    } catch {}
  }
  return defaultScenes();
}

function saveScenes(list) {
  fs.writeFileSync(SCENES_FILE, JSON.stringify(list, null, 2), "utf8");
}

let scenes = loadScenes();

function applyDemoCommands(device, commands) {
  for (const cmd of commands) {
    const code = String(cmd.code);
    const val = cmd.value;
    const dp = device.dataPoints.find((d) => d.code === code);
    if (dp) {
      dp.value = dp.type === "Json" && typeof val !== "string" ? JSON.stringify(val) : val;
    } else {
      const inferred =
        typeof val === "boolean" ? "Boolean" : typeof val === "number" ? "Integer" : "String";
      device.dataPoints.push({
        code,
        label: formatDpLabel(code),
        type: inferred,
        mode: "rw",
        value: val,
        spec: {},
      });
    }

    if (device.id === "demo_plug_02" && code === "switch_1") {
      const pDp = device.dataPoints.find((d) => d.code === "cur_power");
      const cDp = device.dataPoints.find((d) => d.code === "cur_current");
      if (pDp) pDp.value = val ? 1245 : 0;
      if (cDp) cDp.value = val ? 540 : 0;
    }
    if (device.id === "demo_curtain_05") {
      const sDp = device.dataPoints.find((d) => d.code === "percent_state");
      const cDp = device.dataPoints.find((d) => d.code === "percent_control");
      if (code === "percent_control" && sDp) sDp.value = Number(val);
      if (code === "control") {
        if (val === "open") {
          if (cDp) cDp.value = 100;
          if (sDp) sDp.value = 100;
        } else if (val === "close") {
          if (cDp) cDp.value = 0;
          if (sDp) sDp.value = 0;
        }
      }
    }
  }
}

// ============================================================================
// Tuya Cloud OpenAPI v2.0 Client
// ============================================================================

function canonicalUrl(pathAndQuery) {
  const qIdx = pathAndQuery.indexOf("?");
  if (qIdx < 0) return pathAndQuery;
  const p = pathAndQuery.slice(0, qIdx);
  const query = pathAndQuery.slice(qIdx + 1);
  if (!query) return p;
  const sorted = query
    .split("&")
    .filter(Boolean)
    .map((pair) => {
      const eq = pair.indexOf("=");
      return { k: eq >= 0 ? pair.slice(0, eq) : pair, raw: pair };
    })
    .sort((a, b) => a.k.localeCompare(b.k))
    .map((x) => x.raw)
    .join("&");
  return `${p}?${sorted}`;
}

async function tuyaRawRequest(method, pathAndQuery, bodyJson, cfg, accessToken = "") {
  const baseUrl = REGION_HOSTS[cfg.region] || REGION_HOSTS.eu;
  const canonical = canonicalUrl(pathAndQuery);
  const fullUrl = baseUrl + canonical;
  const t = String(Date.now());
  const contentHash = crypto.createHash("sha256").update(bodyJson || "", "utf8").digest("hex");
  const stringToSign = `${method.toUpperCase()}\n${contentHash}\n\n${canonical}`;
  const signPayload = accessToken
    ? `${cfg.accessId}${accessToken}${t}${stringToSign}`
    : `${cfg.accessId}${t}${stringToSign}`;
  const sign = crypto
    .createHmac("sha256", cfg.accessSecret)
    .update(signPayload, "utf8")
    .digest("hex")
    .toUpperCase();

  const headers = {
    client_id: cfg.accessId,
    sign,
    t,
    sign_method: "HMAC-SHA256",
  };
  if (accessToken) headers.access_token = accessToken;
  if (bodyJson) headers["Content-Type"] = "application/json";

  const start = Date.now();
  const resp = await fetch(fullUrl, {
    method: method.toUpperCase(),
    headers,
    body: bodyJson || undefined,
  });
  const text = await resp.text();
  const latencyMs = Date.now() - start;
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {}
  return { httpStatus: resp.status, latencyMs, data, raw: text };
}

async function getTuyaToken(cfg, forceRefresh = false) {
  const cacheKey = `${cfg.region}|${cfg.accessId}|${cfg.accessSecret}`;
  const now = Date.now();
  if (!forceRefresh && tokenCache.accessToken && tokenCache.cacheKey === cacheKey && now < tokenCache.expiresAt) {
    return { ok: true, token: tokenCache.accessToken, latencyMs: 0 };
  }
  if (!cfg.accessId || !cfg.accessSecret) {
    return { ok: false, error: "Tuya Access ID and Access Secret are not configured." };
  }
  const res = await tuyaRawRequest("GET", "/v1.0/token?grant_type=1", "", cfg);
  if (!res.data) {
    return { ok: false, error: `Invalid response from Tuya Cloud (HTTP ${res.httpStatus}).`, latencyMs: res.latencyMs };
  }
  if (!res.data.success) {
    return {
      ok: false,
      error: `Tuya Auth Error [${res.data.code}]: ${res.data.msg}`,
      tuyaCode: res.data.code,
      latencyMs: res.latencyMs,
    };
  }
  const token = res.data.result.access_token;
  const expireSec = Number(res.data.result.expire_time || 7200);
  tokenCache.accessToken = token;
  tokenCache.expiresAt = now + (expireSec - 60) * 1000;
  tokenCache.cacheKey = cacheKey;
  return { ok: true, token, expireTime: expireSec, latencyMs: res.latencyMs };
}

async function tuyaApi(method, pathAndQuery, bodyObj, cfg) {
  let tok = await getTuyaToken(cfg);
  if (!tok.ok) return tok;
  const bodyJson = bodyObj ? JSON.stringify(bodyObj) : "";
  let res = await tuyaRawRequest(method, pathAndQuery, bodyJson, cfg, tok.token);
  if (res.data && !res.data.success && String(res.data.code) === "1010") {
    tok = await getTuyaToken(cfg, true);
    if (!tok.ok) return tok;
    res = await tuyaRawRequest(method, pathAndQuery, bodyJson, cfg, tok.token);
  }
  if (!res.data) {
    return { ok: false, error: `Empty or non-JSON response (HTTP ${res.httpStatus})`, latencyMs: res.latencyMs };
  }
  if (!res.data.success) {
    return {
      ok: false,
      error: `Tuya API Error [${res.data.code}]: ${res.data.msg}`,
      tuyaCode: res.data.code,
      latencyMs: res.latencyMs,
    };
  }
  return { ok: true, result: res.data.result, latencyMs: res.latencyMs };
}

function mapCategory(code) {
  if (["dj", "dd", "fwl", "dc", "xdd", "fwd", "gyd", "tyndj", "ykq", "mbd"].includes(code)) return "light";
  if (["cz", "pc"].includes(code)) return "plug";
  if (["kg", "tdq", "cjkg", "wxkg"].includes(code)) return "switch";
  if (["wk", "kt", "ktkzq", "kj", "jsq", "cs", "fs", "qn"].includes(code)) return "climate";
  if (["wsdcg", "pir", "mcs", "ywbj", "rqbj", "sj", "ldcg", "co2bj", "pm25"].includes(code)) return "sensor";
  if (["cl", "clkg", "mc"].includes(code)) return "curtain";
  if (["sp", "ms", "jtmspro"].includes(code)) return "security";
  return "other";
}

function formatDpLabel(code) {
  const known = {
    switch_led: "Power",
    switch_1: "Switch 1",
    switch_2: "Switch 2",
    switch_3: "Switch 3",
    switch_4: "Switch 4",
    switch_5: "Switch 5",
    switch_6: "Switch 6",
    switch_usb1: "USB 1",
    switch_usb2: "USB 2",
    switch: "Power",
    work_mode: "Work Mode",
    bright_value: "Brightness",
    bright_value_v2: "Brightness",
    temp_value: "Color Temp",
    temp_value_v2: "Color Temp",
    colour_data: "Color",
    colour_data_v2: "Color",
    countdown_1: "Countdown Timer",
    cur_power: "Live Power",
    cur_voltage: "Voltage",
    cur_current: "Current",
    relay_status: "Power-On State",
    temp_set: "Target Temp",
    temp_current: "Current Temp",
    va_temperature: "Temperature",
    va_humidity: "Humidity",
    battery_percentage: "Battery",
    fan_speed_enum: "Fan Speed",
    percent_control: "Open Position",
    percent_state: "Current Position",
    child_lock: "Child Lock",
    pm25: "PM2.5",
    filter_life: "Filter Life",
  };
  if (known[code]) return known[code];
  return code
    .split("_")
    .filter(Boolean)
    .map((p) => p[0].toUpperCase() + p.slice(1))
    .join(" ");
}

async function getCloudSpec(deviceId, cfg) {
  if (specCache.has(deviceId)) return specCache.get(deviceId);
  const res = await tuyaApi("GET", `/v1.0/iot-03/devices/${deviceId}/specification`, null, cfg);
  if (res.ok && res.result) {
    specCache.set(deviceId, res.result);
    return res.result;
  }
  return null;
}

function normalizeCloudDevice(rawDev, spec, statusList, room = "General", homeId = "cloud_all") {
  const statusMap = {};
  for (const st of statusList || rawDev.status || []) {
    if (st && st.code) statusMap[st.code] = st.value;
  }

  const dpCustomNames = rawDev.dpName || rawDev.dp_name || {};
  const dps = [];
  const seen = new Set();

  const pushSpec = (item, mode) => {
    if (!item || !item.code || seen.has(item.code)) return;
    seen.add(item.code);
    let parsedSpec = {};
    if (item.values) {
      try {
        const vObj = typeof item.values === "string" ? JSON.parse(item.values) : item.values;
        if (item.type === "Integer") {
          parsedSpec = {
            min: Number(vObj.min ?? 0),
            max: Number(vObj.max ?? 100),
            step: Math.max(1, Number(vObj.step ?? 1)),
            scale: Number(vObj.scale ?? 0),
            unit: String(vObj.unit ?? ""),
          };
        } else if (item.type === "Enum" && Array.isArray(vObj.range)) {
          parsedSpec = { range: vObj.range };
        } else if (item.type === "Json" && item.code.startsWith("colour_data")) {
          parsedSpec = { schema: "colour" };
        }
      } catch {}
    }
    const dpIdKey = item.dp_id !== undefined && item.dp_id !== null ? String(item.dp_id) : "";
    const resolvedLabel =
      (dpCustomNames[item.code] && String(dpCustomNames[item.code]).trim()) ||
      (dpIdKey && dpCustomNames[dpIdKey] && String(dpCustomNames[dpIdKey]).trim()) ||
      item.name ||
      formatDpLabel(item.code);
    dps.push({
      code: item.code,
      label: resolvedLabel,
      type: item.type || "String",
      mode,
      value: Object.prototype.hasOwnProperty.call(statusMap, item.code) ? statusMap[item.code] : null,
      spec: parsedSpec,
    });
  };

  if (spec) {
    for (const fn of spec.functions || []) pushSpec(fn, "rw");
    for (const st of spec.status || []) pushSpec(st, "ro");
  }

  for (const [code, value] of Object.entries(statusMap)) {
    if (seen.has(code)) continue;
    const type = typeof value === "boolean" ? "Boolean" : typeof value === "number" ? "Integer" : "String";
    dps.push({
      code,
      label: formatDpLabel(code),
      type,
      mode: code.startsWith("switch") ? "rw" : "ro",
      value,
      spec: {},
    });
  }

  const devId = String(rawDev.id || rawDev.device_id || "");
  const rawCat = String(rawDev.category || "other");
  return {
    id: devId,
    name: rawDev.customName || rawDev.name || devId,
    category: mapCategory(rawCat),
    rawCategory: rawCat,
    productName: rawDev.product_name || rawDev.productName || rawCat,
    online: Boolean(rawDev.online ?? rawDev.is_online ?? false),
    room,
    homeId,
    model: rawDev.model || "",
    ip: rawDev.ip || "",
    icon: rawDev.icon || "",
    dataPoints: dps,
  };
}

// ============================================================================
// Tuya Device Sharing SDK (Home Assistant-style User Code + QR Code Login)
// ============================================================================

function randomNonce(len = 12) {
  const chars = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678";
  const bytes = crypto.randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) out += chars[bytes[i] % chars.length];
  return out;
}

function aesGcmEncryptTuya(plaintext, secretKey16) {
  const key = Buffer.from(secretKey16, "utf8");
  const iv = Buffer.from(randomNonce(12), "utf8");
  const cipher = crypto.createCipheriv("aes-128-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return iv.toString("base64") + Buffer.concat([ct, tag]).toString("base64");
}

function aesGcmDecryptTuya(base64Payload, secretKey16) {
  const raw = Buffer.from(base64Payload, "base64");
  const key = Buffer.from(secretKey16, "utf8");
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(raw.length - 16);
  const ct = raw.subarray(12, raw.length - 16);
  const decipher = crypto.createDecipheriv("aes-128-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
}

async function startTuyaQrLogin(userCode, clientId = DEFAULT_SHARING_CLIENT_ID, schema = DEFAULT_SHARING_SCHEMA) {
  const uc = (userCode || "").trim();
  if (!uc) {
    return { ok: false, error: "User Code is required (find it in Smart Life -> Me -> Settings -> Account and Security)." };
  }
  const qs = new URLSearchParams({ clientid: clientId, usercode: uc, schema }).toString();
  const url = `${SHARING_GATEWAY}/v1.0/m/life/home-assistant/qrcode/tokens?${qs}`;
  const start = Date.now();
  try {
    const resp = await fetch(url, { method: "POST" });
    const text = await resp.text();
    const latencyMs = Date.now() - start;
    let data = null;
    try { data = JSON.parse(text); } catch {}
    if (!data) return { ok: false, error: `Unexpected response from Tuya QR gateway (HTTP ${resp.status}).`, latencyMs };
    if (!data.success || !data.result || !data.result.qrcode) {
      return {
        ok: false,
        error: data.msg ? `Tuya QR Error [${data.code}]: ${data.msg}` : "Failed to generate QR code. Check your User Code.",
        tuyaCode: data.code,
        latencyMs,
      };
    }
    const qrToken = String(data.result.qrcode);
    return {
      ok: true,
      qrToken,
      qrPayload: `tuyaSmart--qrLogin?token=${qrToken}`,
      userCode: uc,
      expiresInSec: 180,
      latencyMs,
    };
  } catch (e) {
    return { ok: false, error: `Could not reach Tuya QR gateway (${SHARING_GATEWAY}): ${e.message}` };
  }
}

async function pollTuyaQrLogin(qrToken, userCode, clientId = DEFAULT_SHARING_CLIENT_ID) {
  const qs = new URLSearchParams({ clientid: clientId, usercode: (userCode || "").trim() }).toString();
  const url = `${SHARING_GATEWAY}/v1.0/m/life/home-assistant/qrcode/tokens/${encodeURIComponent(qrToken.trim())}?${qs}`;
  try {
    const resp = await fetch(url, { method: "GET" });
    const text = await resp.text();
    let data = null;
    try { data = JSON.parse(text); } catch {}
    if (!data) return { ok: false, status: "error", error: `Invalid response from Tuya gateway (HTTP ${resp.status}).` };
    if (data.success && data.result && data.result.access_token) {
      const r = data.result;
      return {
        ok: true,
        status: "confirmed",
        endpoint: (r.endpoint || SHARING_GATEWAY).replace(/\/+$/, ""),
        terminalId: String(r.terminal_id || ""),
        uid: String(r.uid || ""),
        username: String(r.username || r.uid || ""),
        accessToken: String(r.access_token),
        refreshToken: String(r.refresh_token || ""),
        serverT: Number(data.t || Date.now()),
        expireTime: Number(r.expire_time || 7200),
      };
    }
    const msg = String(data.msg || "Not confirmed yet");
    const codeStr = String(data.code || "");
    return { ok: true, status: "pending", message: msg, tuyaCode: codeStr };
  } catch (e) {
    return { ok: false, status: "error", error: `Network error polling Tuya QR login: ${e.message}` };
  }
}

async function sharingRawRequest(method, apiPath, paramsObj, bodyObj, cfg) {
  const endpoint = (cfg.sharingEndpoint || SHARING_GATEWAY).replace(/\/+$/, "");
  const clientId = cfg.sharingClientId || DEFAULT_SHARING_CLIENT_ID;
  const refreshToken = cfg.sharingRefreshToken || "";
  if (!refreshToken) {
    return { ok: false, error: "Tuya QR sharing session is not connected. Please scan the QR code to sign in." };
  }

  // Exact tuya_sharing/customerapi.py key derivation
  const rid = crypto.randomUUID();
  const t = String(Date.now());
  const hashKey = crypto.createHash("md5").update(rid + refreshToken, "utf8").digest("hex");
  const secretKey = crypto.createHmac("sha256", rid).update(hashKey, "utf8").digest("hex").slice(0, 16);

  let queryEnc = "";
  let fullUrl = `${endpoint}${apiPath}`;
  if (paramsObj && Object.keys(paramsObj).length) {
    queryEnc = aesGcmEncryptTuya(JSON.stringify(paramsObj), secretKey);
    const sep = apiPath.includes("?") ? "&" : "?";
    fullUrl = `${fullUrl}${sep}encdata=${encodeURIComponent(queryEnc)}`;
  }

  let bodyEnc = "";
  let wireBody = undefined;
  if (bodyObj) {
    bodyEnc = aesGcmEncryptTuya(JSON.stringify(bodyObj), secretKey);
    wireBody = JSON.stringify({ encdata: bodyEnc });
  }

  const headers = {
    "X-appKey": clientId,
    "X-requestId": rid,
    "X-sid": "",
    "X-time": t,
  };
  if (cfg.sharingAccessToken) headers["X-token"] = cfg.sharingAccessToken;

  const signParts = ["X-appKey", "X-requestId", "X-sid", "X-time", "X-token"]
    .filter((k) => headers[k])
    .map((k) => `${k}=${headers[k]}`);
  let signStr = signParts.join("||");
  if (queryEnc) signStr += queryEnc;
  if (bodyEnc) signStr += bodyEnc;

  headers["X-sign"] = crypto.createHmac("sha256", hashKey).update(signStr, "utf8").digest("hex");
  if (wireBody) headers["Content-Type"] = "application/json";

  const start = Date.now();
  try {
    const resp = await fetch(fullUrl, { method: method.toUpperCase(), headers, body: wireBody });
    const text = await resp.text();
    const latencyMs = Date.now() - start;
    let parsed = null;
    try { parsed = JSON.parse(text); } catch {}
    if (!parsed) return { ok: false, error: `Invalid response from Tuya Sharing API (HTTP ${resp.status}).`, latencyMs };
    if (!parsed.success) {
      return { ok: false, error: `Tuya Sharing Error [${parsed.code}]: ${parsed.msg}`, tuyaCode: String(parsed.code), latencyMs };
    }
    let result = parsed.result;
    if (typeof result === "string" && result.trim()) {
      try {
        const dec = aesGcmDecryptTuya(result, secretKey);
        try { result = JSON.parse(dec); } catch { result = dec; }
      } catch {}
    }
    return { ok: true, result, serverT: parsed.t, latencyMs };
  } catch (e) {
    return { ok: false, error: `Tuya Sharing request failed: ${e.message}`, latencyMs: Date.now() - start };
  }
}

async function refreshSharingToken(cfg) {
  if (!cfg.sharingRefreshToken) return { ok: false, error: "Refresh token missing." };
  const r = await sharingRawRequest("GET", `/v1.0/m/token/${cfg.sharingRefreshToken}`, null, null, cfg);
  if (!r.ok || !r.result) return r;
  const newAccess = r.result.accessToken || r.result.access_token;
  const newRefresh = r.result.refreshToken || r.result.refresh_token;
  if (newAccess) cfg.sharingAccessToken = String(newAccess);
  if (newRefresh) cfg.sharingRefreshToken = String(newRefresh);
  if (r.result.uid) cfg.sharingUid = String(r.result.uid);
  const expireSec = Number(r.result.expireTime ?? r.result.expire_time ?? 7200);
  cfg.sharingExpiresAt = Number(r.serverT || Date.now()) + expireSec * 1000;
  saveConfig(cfg);
  return { ok: true };
}

async function sharingApi(method, apiPath, paramsObj, bodyObj, cfg) {
  if (cfg.sharingExpiresAt > 0 && cfg.sharingExpiresAt - Date.now() < 300000) {
    await refreshSharingToken(cfg);
  }
  let res = await sharingRawRequest(method, apiPath, paramsObj, bodyObj, cfg);
  if (!res.ok && (res.tuyaCode === "1010" || /token is invalid|token is expired/i.test(res.error || ""))) {
    const ref = await refreshSharingToken(cfg);
    if (ref.ok) res = await sharingRawRequest(method, apiPath, paramsObj, bodyObj, cfg);
  }
  return res;
}

async function getSharingHomes(cfg) {
  const r = await sharingApi("GET", "/v1.0/m/life/users/homes", null, null, cfg);
  if (!r.ok) return r;
  const homes = (Array.isArray(r.result) ? r.result : []).map((h) => ({
    id: String(h.ownerId ?? h.homeId ?? h.home_id ?? h.id ?? ""),
    name: h.name || "My Home",
    geoName: h.geoName || h.geo_name || "Smart Life",
  }));
  if (!homes.length) homes.push({ id: "sharing_all", name: "My Tuya Home", geoName: "Smart Life" });
  return { ok: true, homes };
}

async function getSharingSpec(deviceId, cfg) {
  const key = `sh:${deviceId}`;
  if (specCache.has(key)) return specCache.get(key);
  const r = await sharingApi("GET", `/v1.1/m/life/${deviceId}/specifications`, null, null, cfg);
  if (r.ok && r.result) {
    specCache.set(key, r.result);
    return r.result;
  }
  return null;
}

async function getSharingDevices(cfg, homeId = "") {
  let targetIds = [];
  if (homeId && homeId !== "all" && homeId !== "sharing_all") {
    targetIds = [homeId];
  } else {
    const hRes = await getSharingHomes(cfg);
    if (!hRes.ok) return hRes;
    targetIds = hRes.homes.map((h) => h.id).filter((id) => id && id !== "sharing_all");
  }
  const devices = [];
  const seen = new Set();
  for (const hid of targetIds) {
    const r = await sharingApi("GET", "/v1.0/m/life/ha/home/devices", { homeId: hid }, null, cfg);
    if (!r.ok) return r;
    for (const rd of Array.isArray(r.result) ? r.result : []) {
      const devId = String(rd.id || rd.device_id || "");
      if (!devId || seen.has(devId)) continue;
      seen.add(devId);
      const spec = await getSharingSpec(devId, cfg);
      devices.push(normalizeCloudDevice(rd, spec, rd.status, rd.roomName || "General", hid));
    }
  }
  return { ok: true, devices };
}

// ============================================================================
// HTTP Helpers & Router
// ============================================================================

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      if (!raw.trim()) return resolve(null);
      try {
        resolve(JSON.parse(raw));
      } catch (e) {
        reject(e);
      }
    });
    req.on("error", reject);
  });
}

function serveStatic(res, pathname) {
  const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  const full = path.resolve(PUBLIC_DIR, rel);
  if (!full.startsWith(path.resolve(PUBLIC_DIR)) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) {
    res.writeHead(404);
    res.end("Not Found");
    return;
  }
  const ext = path.extname(full).toLowerCase();
  const data = fs.readFileSync(full);
  res.writeHead(200, {
    "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
    "Cache-Control": "no-cache",
    "Content-Length": data.length,
  });
  res.end(data);
}

async function handleApi(req, res, urlObj) {
  const method = req.method.toUpperCase();
  const pathname = urlObj.pathname;

  if (method === "GET" && pathname === "/api/health") {
    return sendJson(res, 200, {
      ok: true,
      runtime: "node",
      mode: config.mode,
      configured: Boolean(config.accessId && config.accessSecret),
      region: config.region,
      timestamp: Date.now(),
    });
  }

  if (method === "GET" && pathname === "/api/config") {
    return sendJson(res, 200, { ok: true, config: publicConfig(config) });
  }

  if (method === "POST" && pathname === "/api/config") {
    const body = await readJson(req);
    if (!body) return sendJson(res, 400, { ok: false, error: "Missing JSON body" });
    if (body.mode === "demo" || body.mode === "cloud" || body.mode === "sharing") config.mode = body.mode;
    if (body.region && REGION_HOSTS[body.region]) config.region = body.region;
    if (typeof body.accessId === "string") config.accessId = body.accessId.trim();
    if (typeof body.accessSecret === "string" && body.accessSecret.trim()) config.accessSecret = body.accessSecret.trim();
    if (body.clearSecret === true) config.accessSecret = "";
    if (typeof body.uid === "string") config.uid = body.uid.trim();
    if (typeof body.pollIntervalMs === "number") config.pollIntervalMs = body.pollIntervalMs;
    tokenCache.accessToken = null;
    specCache.clear();
    saveConfig(config);
    return sendJson(res, 200, { ok: true, config: publicConfig(config) });
  }

  if (method === "POST" && pathname === "/api/test-connection") {
    const body = (await readJson(req)) || {};
    const testCfg = {
      region: body.region || config.region,
      accessId: (body.accessId ?? config.accessId).trim(),
      accessSecret: (body.accessSecret && body.accessSecret.trim() ? body.accessSecret : config.accessSecret).trim(),
      uid: (body.uid ?? config.uid).trim(),
    };
    const tok = await getTuyaToken(testCfg, true);
    if (!tok.ok) {
      return sendJson(res, 200, {
        ok: false,
        error: tok.error,
        latencyMs: tok.latencyMs,
        regionUrl: REGION_HOSTS[testCfg.region],
      });
    }
    return sendJson(res, 200, {
      ok: true,
      message: "Successfully authenticated with Tuya IoT Cloud!",
      latencyMs: tok.latencyMs,
      expireTime: tok.expireTime,
      regionUrl: REGION_HOSTS[testCfg.region],
    });
  }

  if (method === "POST" && pathname === "/api/tuya-qr/start") {
    const body = (await readJson(req)) || {};
    const clientId = body.clientId || DEFAULT_SHARING_CLIENT_ID;
    const schema = body.schema || DEFAULT_SHARING_SCHEMA;
    const r = await startTuyaQrLogin(body.userCode || "", clientId, schema);
    if (!r.ok) return sendJson(res, 200, r);
    config.sharingUserCode = r.userCode;
    config.sharingClientId = clientId;
    config.sharingSchema = schema;
    saveConfig(config);
    return sendJson(res, 200, r);
  }

  if (method === "POST" && pathname === "/api/tuya-qr/poll") {
    const body = (await readJson(req)) || {};
    const qrToken = body.qrToken || "";
    const userCode = body.userCode || config.sharingUserCode || "";
    const clientId = body.clientId || config.sharingClientId || DEFAULT_SHARING_CLIENT_ID;
    if (!qrToken || !userCode) {
      return sendJson(res, 400, { ok: false, status: "error", error: "qrToken and userCode are required." });
    }
    const r = await pollTuyaQrLogin(qrToken, userCode, clientId);
    if (r.ok && r.status === "confirmed") {
      config.mode = "sharing";
      config.sharingUserCode = userCode.trim();
      config.sharingClientId = clientId;
      config.sharingEndpoint = r.endpoint;
      config.sharingTerminalId = r.terminalId;
      config.sharingUid = r.uid;
      config.sharingUsername = r.username;
      config.sharingAccessToken = r.accessToken;
      config.sharingRefreshToken = r.refreshToken;
      config.sharingExpiresAt = (r.serverT || Date.now()) + r.expireTime * 1000;
      specCache.clear();
      saveConfig(config);
      return sendJson(res, 200, {
        ok: true,
        status: "confirmed",
        config: publicConfig(config),
        account: { username: r.username, uid: r.uid, endpoint: r.endpoint },
      });
    }
    return sendJson(res, 200, r);
  }

  if (method === "POST" && pathname === "/api/tuya-qr/logout") {
    config.sharingAccessToken = "";
    config.sharingRefreshToken = "";
    config.sharingSecret = "";
    config.sharingEndpoint = "";
    config.sharingTerminalId = "";
    config.sharingUid = "";
    config.sharingUsername = "";
    config.sharingExpiresAt = 0;
    if (config.mode === "sharing") config.mode = "demo";
    specCache.clear();
    saveConfig(config);
    return sendJson(res, 200, { ok: true, config: publicConfig(config) });
  }

  if (method === "GET" && pathname === "/api/homes") {
    if (config.mode === "demo") {
      return sendJson(res, 200, { ok: true, mode: "demo", homes: demoState.homes });
    }
    if (config.mode === "sharing") {
      const r = await getSharingHomes(config);
      if (!r.ok) return sendJson(res, 502, { ok: false, mode: "sharing", error: r.error });
      return sendJson(res, 200, { ok: true, mode: "sharing", homes: r.homes });
    }
    if (config.uid) {
      const r = await tuyaApi("GET", `/v1.0/users/${config.uid}/homes`, null, config);
      if (r.ok && Array.isArray(r.result) && r.result.length) {
        return sendJson(res, 200, {
          ok: true,
          mode: "cloud",
          homes: r.result.map((h) => ({ id: String(h.home_id), name: h.name, geoName: h.geo_name || "Tuya Cloud" })),
        });
      }
    }
    return sendJson(res, 200, {
      ok: true,
      mode: "cloud",
      homes: [{ id: "cloud_all", name: "All Tuya Cloud Devices", geoName: config.region.toUpperCase() }],
    });
  }

  if (method === "GET" && pathname === "/api/devices") {
    const homeId = urlObj.searchParams.get("homeId") || "";
    if (config.mode === "demo") {
      const all = Object.values(demoState.devices);
      const filtered = homeId && homeId !== "all" ? all.filter((d) => d.homeId === homeId) : all;
      return sendJson(res, 200, { ok: true, mode: "demo", devices: filtered });
    }
    if (config.mode === "sharing") {
      const r = await getSharingDevices(config, homeId);
      if (!r.ok) return sendJson(res, 502, { ok: false, mode: "sharing", error: r.error });
      return sendJson(res, 200, { ok: true, mode: "sharing", devices: r.devices });
    }

    let rawDevices = [];
    const roomByDevId = {};
    if (homeId && homeId !== "cloud_all" && config.uid) {
      const r = await tuyaApi("GET", `/v1.0/homes/${homeId}/devices`, null, config);
      if (r.ok && Array.isArray(r.result)) rawDevices = r.result;
      const roomsRes = await tuyaApi("GET", `/v1.0/homes/${homeId}/rooms`, null, config);
      if (roomsRes.ok && roomsRes.result && Array.isArray(roomsRes.result.rooms)) {
        for (const rm of roomsRes.result.rooms) {
          const rmDevs = await tuyaApi("GET", `/v1.0/homes/${homeId}/rooms/${rm.room_id}/devices`, null, config);
          if (rmDevs.ok && Array.isArray(rmDevs.result)) {
            for (const rd of rmDevs.result) roomByDevId[String(rd.id)] = rm.name;
          }
        }
      }
    }
    if (!rawDevices.length) {
      const endpoint = config.uid
        ? `/v1.0/users/${config.uid}/devices`
        : `/v2.0/cloud/thing/device?page_size=20`;
      const r = await tuyaApi("GET", endpoint, null, config);
      if (!r.ok) return sendJson(res, 502, { ok: false, mode: "cloud", error: r.error });
      rawDevices = Array.isArray(r.result) ? r.result : [];
    }

    const devices = [];
    for (const rd of rawDevices) {
      const devId = String(rd.id || rd.device_id || "");
      if (!devId) continue;
      const spec = await getCloudSpec(devId, config);
      const st = await tuyaApi("GET", `/v1.0/iot-03/devices/${devId}/status`, null, config);
      devices.push(normalizeCloudDevice(rd, spec, st.ok ? st.result : rd.status, roomByDevId[devId] || "General", homeId || "cloud_all"));
    }
    return sendJson(res, 200, { ok: true, mode: "cloud", devices });
  }

  let m = pathname.match(/^\/api\/devices\/([^/]+)\/commands$/);
  if (method === "POST" && m) {
    const devId = decodeURIComponent(m[1]);
    const body = await readJson(req);
    if (!body || !Array.isArray(body.commands)) {
      return sendJson(res, 400, { ok: false, error: "Body must contain 'commands' array" });
    }
    if (config.mode === "demo") {
      const dev = demoState.devices[devId];
      if (!dev) return sendJson(res, 404, { ok: false, error: `Demo device not found: ${devId}` });
      if (!dev.online) return sendJson(res, 409, { ok: false, error: `${dev.name} is currently offline.` });
      applyDemoCommands(dev, body.commands);
      return sendJson(res, 200, { ok: true, mode: "demo", latencyMs: 18, device: dev });
    }
    if (config.mode === "sharing") {
      const r = await sharingApi("POST", `/v1.1/m/thing/${devId}/commands`, null, { commands: body.commands }, config);
      if (!r.ok) return sendJson(res, 502, { ok: false, mode: "sharing", error: r.error, latencyMs: r.latencyMs });
      return sendJson(res, 200, { ok: true, mode: "sharing", latencyMs: r.latencyMs, result: r.result });
    }
    let r = await tuyaApi("POST", `/v1.0/iot-03/devices/${devId}/commands`, { commands: body.commands }, config);
    if (!r.ok) {
      const fb = await tuyaApi("POST", `/v1.0/devices/${devId}/commands`, { commands: body.commands }, config);
      if (!fb.ok) return sendJson(res, 502, { ok: false, mode: "cloud", error: r.error, latencyMs: r.latencyMs });
      r = fb;
    }
    return sendJson(res, 200, { ok: true, mode: "cloud", latencyMs: r.latencyMs, result: r.result });
  }

  m = pathname.match(/^\/api\/devices\/([^/]+)$/);
  if (method === "GET" && m) {
    const devId = decodeURIComponent(m[1]);
    if (config.mode === "demo") {
      const dev = demoState.devices[devId];
      return dev
        ? sendJson(res, 200, { ok: true, mode: "demo", device: dev })
        : sendJson(res, 404, { ok: false, error: "Device not found" });
    }
    if (config.mode === "sharing") {
      const detail = await sharingApi("GET", "/v1.0/m/life/ha/devices/detail", { devIds: devId }, null, config);
      const rawDev = detail.ok && Array.isArray(detail.result) ? detail.result[0] : null;
      if (!rawDev) return sendJson(res, 502, { ok: false, mode: "sharing", error: detail.error || "Device detail unavailable" });
      const spec = await getSharingSpec(devId, config);
      return sendJson(res, 200, {
        ok: true,
        mode: "sharing",
        device: normalizeCloudDevice(rawDev, spec, rawDev.status),
      });
    }
    const info = await tuyaApi("GET", `/v1.0/devices/${devId}`, null, config);
    if (!info.ok) return sendJson(res, 502, { ok: false, error: info.error });
    const spec = await getCloudSpec(devId, config);
    const st = await tuyaApi("GET", `/v1.0/iot-03/devices/${devId}/status`, null, config);
    return sendJson(res, 200, {
      ok: true,
      mode: "cloud",
      device: normalizeCloudDevice(info.result, spec, st.ok ? st.result : info.result.status),
    });
  }

  if (method === "GET" && pathname === "/api/scenes") {
    return sendJson(res, 200, { ok: true, scenes });
  }

  if (method === "POST" && pathname === "/api/scenes") {
    const body = await readJson(req);
    if (!body || !body.name || !body.name.trim()) {
      return sendJson(res, 400, { ok: false, error: "Scene name is required" });
    }
    const scene = {
      id: `scene_${crypto.randomBytes(4).toString("hex")}`,
      name: body.name.trim(),
      icon: body.icon || "sparkles",
      description: body.description || "Custom smart scene",
      actions: Array.isArray(body.actions) ? body.actions : [],
    };
    scenes.push(scene);
    saveScenes(scenes);
    return sendJson(res, 201, { ok: true, scene, scenes });
  }

  m = pathname.match(/^\/api\/scenes\/([^/]+)$/);
  if (method === "DELETE" && m) {
    const sceneId = decodeURIComponent(m[1]);
    scenes = scenes.filter((s) => s.id !== sceneId);
    saveScenes(scenes);
    return sendJson(res, 200, { ok: true, scenes });
  }

  m = pathname.match(/^\/api\/scenes\/([^/]+)\/run$/);
  if (method === "POST" && m) {
    const sceneId = decodeURIComponent(m[1]);
    const scene = scenes.find((s) => s.id === sceneId);
    if (!scene) return sendJson(res, 404, { ok: false, error: "Scene not found" });

    const grouped = new Map();
    for (const act of scene.actions || []) {
      if (!grouped.has(act.deviceId)) grouped.set(act.deviceId, []);
      grouped.get(act.deviceId).push({ code: act.code, value: act.value });
    }

    const results = [];
    for (const [dId, cmds] of grouped.entries()) {
      if (config.mode === "demo") {
        const dev = demoState.devices[dId];
        if (!dev) results.push({ deviceId: dId, ok: false, error: "Not found" });
        else if (!dev.online) results.push({ deviceId: dId, ok: false, error: "Offline" });
        else {
          applyDemoCommands(dev, cmds);
          results.push({ deviceId: dId, ok: true });
        }
      } else if (config.mode === "sharing") {
        const r = await sharingApi("POST", `/v1.1/m/thing/${dId}/commands`, null, { commands: cmds }, config);
        results.push({ deviceId: dId, ok: r.ok, error: r.error });
      } else {
        const r = await tuyaApi("POST", `/v1.0/iot-03/devices/${dId}/commands`, { commands: cmds }, config);
        results.push({ deviceId: dId, ok: r.ok, error: r.error });
      }
    }
    return sendJson(res, 200, { ok: true, scene: scene.name, results });
  }

  if (method === "POST" && pathname === "/api/demo/reset") {
    demoState = createDemoState();
    return sendJson(res, 200, { ok: true, message: "Demo devices reset to defaults" });
  }

  m = pathname.match(/^\/api\/demo\/toggle-online\/([^/]+)$/);
  if (method === "POST" && m) {
    const devId = decodeURIComponent(m[1]);
    const dev = demoState.devices[devId];
    if (!dev) return sendJson(res, 404, { ok: false, error: "Demo device not found" });
    dev.online = !dev.online;
    return sendJson(res, 200, { ok: true, device: dev });
  }

  return sendJson(res, 404, { ok: false, error: `API endpoint not found: ${method} ${pathname}` });
}

const PORT = parsePort();
const server = http.createServer(async (req, res) => {
  try {
    const urlObj = new URL(req.url, `http://${req.headers.host || "localhost"}`);
    if (urlObj.pathname.startsWith("/api/")) {
      await handleApi(req, res, urlObj);
    } else {
      serveStatic(res, urlObj.pathname);
    }
  } catch (err) {
    sendJson(res, 500, { ok: false, error: err.message || "Internal server error" });
  }
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`\n  Tuya Smart Home Web Server (Node.js)`);
  console.log(`  URL  : http://localhost:${PORT}`);
  console.log(`  Mode : ${config.mode.toUpperCase()}`);
  console.log(`  Press Ctrl+C to stop.\n`);
});
