param(
    [int]$Port = 8787,
    [switch]$NoStart
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.Net.Http

# Pure C# AES-128-GCM implementation (NIST SP 800-38D) for .NET Framework 4.x / PS 5.1
if (-not ("TuyaAesGcm" -as [type])) {
    Add-Type -Language CSharp -TypeDefinition @"
using System;
using System.Security.Cryptography;
using System.Text;

public static class TuyaAesGcm
{
    private static byte[] AesEncryptBlock(ICryptoTransform enc, byte[] block)
    {
        byte[] output = new byte[16];
        enc.TransformBlock(block, 0, 16, output, 0);
        return output;
    }

    private static byte[] GfMult(byte[] x, byte[] y)
    {
        byte[] z = new byte[16];
        byte[] v = (byte[])y.Clone();
        for (int i = 0; i < 128; i++)
        {
            if (((x[i >> 3] >> (7 - (i & 7))) & 1) != 0)
            {
                for (int j = 0; j < 16; j++) z[j] ^= v[j];
            }
            bool lsb = (v[15] & 1) != 0;
            for (int j = 15; j > 0; j--)
            {
                v[j] = (byte)((v[j] >> 1) | ((v[j - 1] & 1) << 7));
            }
            v[0] = (byte)(v[0] >> 1);
            if (lsb) v[0] ^= 0xe1;
        }
        return z;
    }

    private static byte[] GHash(byte[] h, byte[] aad, byte[] cipher)
    {
        byte[] y = new byte[16];
        Action<byte[]> updateBlocks = (data) =>
        {
            if (data == null || data.Length == 0) return;
            for (int off = 0; off < data.Length; off += 16)
            {
                int len = Math.Min(16, data.Length - off);
                for (int i = 0; i < len; i++) y[i] ^= data[off + i];
                y = GfMult(y, h);
            }
        };
        updateBlocks(aad);
        updateBlocks(cipher);

        byte[] lenBlock = new byte[16];
        ulong aadBits = (ulong)(aad == null ? 0 : aad.Length) * 8UL;
        ulong ctBits = (ulong)(cipher == null ? 0 : cipher.Length) * 8UL;
        for (int i = 0; i < 8; i++) lenBlock[7 - i] = (byte)((aadBits >> (i * 8)) & 0xff);
        for (int i = 0; i < 8; i++) lenBlock[15 - i] = (byte)((ctBits >> (i * 8)) & 0xff);
        for (int i = 0; i < 16; i++) y[i] ^= lenBlock[i];
        return GfMult(y, h);
    }

    private static void Inc32(byte[] counter)
    {
        for (int i = 15; i >= 12; i--)
        {
            counter[i]++;
            if (counter[i] != 0) break;
        }
    }

    public static byte[] EncryptBytes(byte[] key, byte[] iv, byte[] plaintext)
    {
        if (iv.Length != 12) throw new ArgumentException("GCM requires 12-byte IV");
        using (var aes = Aes.Create())
        {
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            aes.Key = key;
            using (var enc = aes.CreateEncryptor())
            {
                byte[] h = AesEncryptBlock(enc, new byte[16]);
                byte[] j0 = new byte[16];
                Buffer.BlockCopy(iv, 0, j0, 0, 12);
                j0[15] = 1;

                byte[] ctr = (byte[])j0.Clone();
                byte[] ct = new byte[plaintext.Length];
                for (int off = 0; off < plaintext.Length; off += 16)
                {
                    Inc32(ctr);
                    byte[] ks = AesEncryptBlock(enc, ctr);
                    int len = Math.Min(16, plaintext.Length - off);
                    for (int i = 0; i < len; i++) ct[off + i] = (byte)(plaintext[off + i] ^ ks[i]);
                }

                byte[] s = GHash(h, null, ct);
                byte[] eJ0 = AesEncryptBlock(enc, j0);
                byte[] tag = new byte[16];
                for (int i = 0; i < 16; i++) tag[i] = (byte)(s[i] ^ eJ0[i]);

                byte[] result = new byte[iv.Length + ct.Length + 16];
                Buffer.BlockCopy(iv, 0, result, 0, iv.Length);
                Buffer.BlockCopy(ct, 0, result, iv.Length, ct.Length);
                Buffer.BlockCopy(tag, 0, result, iv.Length + ct.Length, 16);
                return result;
            }
        }
    }

    public static byte[] DecryptBytes(byte[] key, byte[] ivCtTag)
    {
        if (ivCtTag.Length < 28) throw new ArgumentException("Encrypted payload too short");
        byte[] iv = new byte[12];
        int ctLen = ivCtTag.Length - 28;
        byte[] ct = new byte[ctLen];
        byte[] tag = new byte[16];
        Buffer.BlockCopy(ivCtTag, 0, iv, 0, 12);
        Buffer.BlockCopy(ivCtTag, 12, ct, 0, ctLen);
        Buffer.BlockCopy(ivCtTag, 12 + ctLen, tag, 0, 16);

        using (var aes = Aes.Create())
        {
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            aes.Key = key;
            using (var enc = aes.CreateEncryptor())
            {
                byte[] h = AesEncryptBlock(enc, new byte[16]);
                byte[] j0 = new byte[16];
                Buffer.BlockCopy(iv, 0, j0, 0, 12);
                j0[15] = 1;

                byte[] s = GHash(h, null, ct);
                byte[] eJ0 = AesEncryptBlock(enc, j0);
                int diff = 0;
                for (int i = 0; i < 16; i++) diff |= (tag[i] ^ (byte)(s[i] ^ eJ0[i]));
                if (diff != 0) throw new CryptographicException("AES-GCM authentication tag mismatch");

                byte[] ctr = (byte[])j0.Clone();
                byte[] pt = new byte[ctLen];
                for (int off = 0; off < ctLen; off += 16)
                {
                    Inc32(ctr);
                    byte[] ks = AesEncryptBlock(enc, ctr);
                    int len = Math.Min(16, ctLen - off);
                    for (int i = 0; i < len; i++) pt[off + i] = (byte)(ct[off + i] ^ ks[i]);
                }
                return pt;
            }
        }
    }

    public static string EncryptTuya(string plaintext, string secretKey16)
    {
        const string chars = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678";
        byte[] rnd = new byte[12];
        using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(rnd); }
        char[] nonceChars = new char[12];
        for (int i = 0; i < 12; i++) nonceChars[i] = chars[rnd[i] % chars.Length];
        byte[] iv = Encoding.UTF8.GetBytes(new string(nonceChars));
        byte[] key = Encoding.UTF8.GetBytes(secretKey16);
        byte[] pt = Encoding.UTF8.GetBytes(plaintext);
        byte[] combined = EncryptBytes(key, iv, pt);
        byte[] ctTag = new byte[combined.Length - 12];
        Buffer.BlockCopy(combined, 12, ctTag, 0, ctTag.Length);
        return Convert.ToBase64String(iv) + Convert.ToBase64String(ctTag);
    }

    public static string DecryptTuya(string base64Payload, string secretKey16)
    {
        byte[] key = Encoding.UTF8.GetBytes(secretKey16);
        byte[] raw = Convert.FromBase64String(base64Payload);
        byte[] pt = DecryptBytes(key, raw);
        return Encoding.UTF8.GetString(pt);
    }
}
"@
}

$SharingGateway = "https://apigw.iotbing.com"
$DefaultSharingClientId = "HA_3y9q4ak7g4ephrvke"
$DefaultSharingSchema = "haauthorize"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PublicDir = Join-Path $RootDir "public"
$ConfigFile = Join-Path $RootDir "config.local.json"
$ScenesFile = Join-Path $RootDir "scenes.local.json"
$EnvFile = Join-Path $RootDir ".env"

$RegionHosts = @{
    eu = "https://openapi.tuyaeu.com"
    we = "https://openapi-weaz.tuyaeu.com"
    us = "https://openapi.tuyaus.com"
    ea = "https://openapi-ueaz.tuyaus.com"
    cn = "https://openapi.tuyacn.com"
    in = "https://openapi.tuyain.com"
    sg = "https://openapi-sg.iotbing.com"
}

$HttpClient = New-Object System.Net.Http.HttpClient
$HttpClient.Timeout = [TimeSpan]::FromSeconds(20)

# Token cache in memory
$script:TokenCache = @{
    accessToken = $null
    expiresAt   = [int64]0
    cacheKey    = ""
}

# Device spec cache (specs rarely change; reduces Tuya API calls)
$script:SpecCache = @{}

function Load-DotEnv {
    $map = @{}
    if (Test-Path $EnvFile) {
        foreach ($line in (Get-Content -Path $EnvFile -Encoding UTF8)) {
            $trimmed = $line.Trim()
            if ($trimmed.Length -eq 0 -or $trimmed.StartsWith("#")) { continue }
            $idx = $trimmed.IndexOf("=")
            if ($idx -gt 0) {
                $k = $trimmed.Substring(0, $idx).Trim()
                $v = $trimmed.Substring($idx + 1).Trim().Trim('"').Trim("'")
                $map[$k] = $v
            }
        }
    }
    return $map
}

function Load-AppConfig {
    $envMap = Load-DotEnv
    $cfg = [ordered]@{
        mode                = "demo"
        region              = if ($envMap.ContainsKey("TUYA_REGION") -and $envMap["TUYA_REGION"]) { $envMap["TUYA_REGION"] } else { "eu" }
        accessId            = if ($envMap.ContainsKey("TUYA_ACCESS_ID")) { $envMap["TUYA_ACCESS_ID"] } else { "" }
        accessSecret        = if ($envMap.ContainsKey("TUYA_ACCESS_SECRET")) { $envMap["TUYA_ACCESS_SECRET"] } else { "" }
        uid                 = if ($envMap.ContainsKey("TUYA_UID")) { $envMap["TUYA_UID"] } else { "" }
        pollIntervalMs      = 10000
        # Tuya Device Sharing QR login session (compatible with open-source tuya-device-sharing-sdk protocol)
        sharingClientId     = if ($envMap.ContainsKey("TUYA_SHARING_CLIENT_ID") -and $envMap["TUYA_SHARING_CLIENT_ID"]) { $envMap["TUYA_SHARING_CLIENT_ID"] } elseif ($env:TUYA_SHARING_CLIENT_ID) { $env:TUYA_SHARING_CLIENT_ID } else { $DefaultSharingClientId }
        sharingSchema       = if ($envMap.ContainsKey("TUYA_SHARING_SCHEMA") -and $envMap["TUYA_SHARING_SCHEMA"]) { $envMap["TUYA_SHARING_SCHEMA"] } elseif ($env:TUYA_SHARING_SCHEMA) { $env:TUYA_SHARING_SCHEMA } else { $DefaultSharingSchema }
        sharingUserCode     = ""
        sharingEndpoint     = ""
        sharingAccessToken  = ""
        sharingRefreshToken = ""
        sharingSecret       = ""
        sharingExpiresAt    = [int64]0
        sharingTerminalId   = ""
        sharingUid          = ""
        sharingUsername     = ""
    }

    if ($cfg.accessId -and $cfg.accessSecret -and $cfg.accessId -ne "your_access_id_here" -and $cfg.accessSecret -ne "your_access_secret_here") {
        $cfg.mode = "cloud"
    }

    if (Test-Path $ConfigFile) {
        try {
            $saved = Get-Content -Path $ConfigFile -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($k in @("mode","region","accessId","accessSecret","uid","sharingClientId","sharingSchema","sharingUserCode","sharingEndpoint","sharingAccessToken","sharingRefreshToken","sharingSecret","sharingTerminalId","sharingUid","sharingUsername")) {
                if ($null -ne $saved.$k -and "$($saved.$k)" -ne "") { $cfg[$k] = [string]$saved.$k }
            }
            if ($null -ne $saved.pollIntervalMs) { $cfg.pollIntervalMs = [int]$saved.pollIntervalMs }
            if ($null -ne $saved.sharingExpiresAt) { $cfg.sharingExpiresAt = [int64]$saved.sharingExpiresAt }
        } catch {
            Write-Warning "Failed to read config.local.json: $_"
        }
    }
    return $cfg
}

function Save-AppConfig($cfg) {
    $json = $cfg | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($ConfigFile, $json, [System.Text.UTF8Encoding]::new($false))
}

function Get-MaskedId([string]$val) {
    if ([string]::IsNullOrWhiteSpace($val)) { return "" }
    if ($val.Length -le 6) { return ("*" * $val.Length) }
    return $val.Substring(0, 4) + ("*" * ($val.Length - 6)) + $val.Substring($val.Length - 2)
}

function Get-PublicConfig($cfg) {
    $hasCloudCreds = (-not [string]::IsNullOrWhiteSpace($cfg.accessId)) -and (-not [string]::IsNullOrWhiteSpace($cfg.accessSecret))
    $hasSharing = (-not [string]::IsNullOrWhiteSpace($cfg.sharingAccessToken)) -and (-not [string]::IsNullOrWhiteSpace($cfg.sharingRefreshToken)) -and (-not [string]::IsNullOrWhiteSpace($cfg.sharingEndpoint))
    return [ordered]@{
        mode              = $cfg.mode
        region            = $cfg.region
        regionUrl         = if ($RegionHosts.ContainsKey($cfg.region)) { $RegionHosts[$cfg.region] } else { $RegionHosts["eu"] }
        accessId          = $cfg.accessId
        accessIdMasked    = Get-MaskedId $cfg.accessId
        hasSecret         = (-not [string]::IsNullOrWhiteSpace($cfg.accessSecret))
        uid               = $cfg.uid
        pollIntervalMs    = $cfg.pollIntervalMs
        configured        = ($hasCloudCreds -or $hasSharing)
        cloudConfigured   = $hasCloudCreds
        sharingConnected  = $hasSharing
        sharingUserCode   = $cfg.sharingUserCode
        sharingEndpoint   = $cfg.sharingEndpoint
        sharingUsername   = $cfg.sharingUsername
        sharingUid        = $cfg.sharingUid
        sharingClientId   = $cfg.sharingClientId
    }
}

$script:Config = Load-AppConfig

# ============================================================================
# Demo Simulator Data & Helpers
# ============================================================================

function New-DemoState {
    return @{
        homes = @(
            [ordered]@{ id = "1001"; name = "My Smart Home"; geoName = "Main Residence" },
            [ordered]@{ id = "1002"; name = "Office Studio"; geoName = "Workspace" }
        )
        devices = [ordered]@{
            "demo_bulb_01" = [ordered]@{
                id          = "demo_bulb_01"
                name        = "Living Room Bulb"
                category    = "light"
                rawCategory = "dj"
                productName = "Smart RGBCW Bulb E27"
                online      = $true
                room        = "Living Room"
                homeId      = "1001"
                model       = "TY-RGBCW-12W"
                ip          = "192.168.1.41"
                dataPoints  = @(
                    [ordered]@{ code = "switch_led"; label = "Power"; type = "Boolean"; mode = "rw"; value = $true; spec = @{} },
                    [ordered]@{ code = "work_mode"; label = "Mode"; type = "Enum"; mode = "rw"; value = "white"; spec = @{ range = @("white", "colour", "scene", "music") } },
                    [ordered]@{ code = "bright_value_v2"; label = "Brightness"; type = "Integer"; mode = "rw"; value = 750; spec = @{ min = 10; max = 1000; step = 10; scale = 1; unit = "%" } },
                    [ordered]@{ code = "temp_value_v2"; label = "Color Temp"; type = "Integer"; mode = "rw"; value = 420; spec = @{ min = 0; max = 1000; step = 10; scale = 0; unit = "K" } },
                    [ordered]@{ code = "colour_data_v2"; label = "Color"; type = "Json"; mode = "rw"; value = '{"h":205,"s":820,"v":950}'; spec = @{ schema = "colour" } },
                    [ordered]@{ code = "countdown_1"; label = "Countdown Timer"; type = "Integer"; mode = "rw"; value = 0; spec = @{ min = 0; max = 86400; step = 60; scale = 0; unit = "s" } }
                )
            }
            "demo_plug_02" = [ordered]@{
                id          = "demo_plug_02"
                name        = "Coffee Maker Plug"
                category    = "plug"
                rawCategory = "cz"
                productName = "16A Energy Monitoring Plug"
                online      = $true
                room        = "Kitchen"
                homeId      = "1001"
                model       = "TY-PLUG-16A"
                ip          = "192.168.1.42"
                dataPoints  = @(
                    [ordered]@{ code = "switch_1"; label = "Socket Power"; type = "Boolean"; mode = "rw"; value = $true; spec = @{} },
                    [ordered]@{ code = "cur_power"; label = "Live Power"; type = "Integer"; mode = "ro"; value = 1245; spec = @{ min = 0; max = 50000; step = 1; scale = 1; unit = "W" } },
                    [ordered]@{ code = "cur_voltage"; label = "Voltage"; type = "Integer"; mode = "ro"; value = 2304; spec = @{ min = 0; max = 5000; step = 1; scale = 1; unit = "V" } },
                    [ordered]@{ code = "cur_current"; label = "Current"; type = "Integer"; mode = "ro"; value = 540; spec = @{ min = 0; max = 20000; step = 1; scale = 0; unit = "mA" } },
                    [ordered]@{ code = "relay_status"; label = "Power-On State"; type = "Enum"; mode = "rw"; value = "memory"; spec = @{ range = @("off", "on", "memory") } }
                )
            }
            "demo_ac_03" = [ordered]@{
                id          = "demo_ac_03"
                name        = "Bedroom Thermostat"
                category    = "climate"
                rawCategory = "wk"
                productName = "Smart Wi-Fi Thermostat"
                online      = $true
                room        = "Bedroom"
                homeId      = "1001"
                model       = "TY-THERM-PRO"
                ip          = "192.168.1.43"
                dataPoints  = @(
                    [ordered]@{ code = "switch"; label = "Power"; type = "Boolean"; mode = "rw"; value = $true; spec = @{} },
                    [ordered]@{ code = "temp_set"; label = "Target Temp"; type = "Integer"; mode = "rw"; value = 220; spec = @{ min = 160; max = 300; step = 5; scale = 1; unit = "°C" } },
                    [ordered]@{ code = "temp_current"; label = "Current Temp"; type = "Integer"; mode = "ro"; value = 234; spec = @{ min = 0; max = 500; step = 1; scale = 1; unit = "°C" } },
                    [ordered]@{ code = "mode"; label = "HVAC Mode"; type = "Enum"; mode = "rw"; value = "cool"; spec = @{ range = @("auto", "cool", "heat", "eco") } },
                    [ordered]@{ code = "fan_speed_enum"; label = "Fan Speed"; type = "Enum"; mode = "rw"; value = "auto"; spec = @{ range = @("low", "mid", "high", "auto") } }
                )
            }
            "demo_sensor_04" = [ordered]@{
                id          = "demo_sensor_04"
                name        = "Balcony Climate Sensor"
                category    = "sensor"
                rawCategory = "wsdcg"
                productName = "Zigbee Temp & Humidity Sensor"
                online      = $true
                room        = "Balcony"
                homeId      = "1001"
                model       = "TY-TH-02"
                ip          = "Zigbee Hub"
                dataPoints  = @(
                    [ordered]@{ code = "va_temperature"; label = "Temperature"; type = "Integer"; mode = "ro"; value = 216; spec = @{ min = -200; max = 600; step = 1; scale = 1; unit = "°C" } },
                    [ordered]@{ code = "va_humidity"; label = "Humidity"; type = "Integer"; mode = "ro"; value = 54; spec = @{ min = 0; max = 100; step = 1; scale = 0; unit = "%" } },
                    [ordered]@{ code = "battery_percentage"; label = "Battery"; type = "Integer"; mode = "ro"; value = 88; spec = @{ min = 0; max = 100; step = 1; scale = 0; unit = "%" } }
                )
            }
            "demo_curtain_05" = [ordered]@{
                id          = "demo_curtain_05"
                name        = "Living Room Blinds"
                category    = "curtain"
                rawCategory = "cl"
                productName = "Smart Curtain Motor"
                online      = $true
                room        = "Living Room"
                homeId      = "1001"
                model       = "TY-BLIND-M1"
                ip          = "192.168.1.45"
                dataPoints  = @(
                    [ordered]@{ code = "control"; label = "Motor Control"; type = "Enum"; mode = "rw"; value = "stop"; spec = @{ range = @("open", "stop", "close") } },
                    [ordered]@{ code = "percent_control"; label = "Open Position"; type = "Integer"; mode = "rw"; value = 65; spec = @{ min = 0; max = 100; step = 5; scale = 0; unit = "%" } },
                    [ordered]@{ code = "percent_state"; label = "Current Position"; type = "Integer"; mode = "ro"; value = 65; spec = @{ min = 0; max = 100; step = 1; scale = 0; unit = "%" } }
                )
            }
            "demo_switch_06" = [ordered]@{
                id          = "demo_switch_06"
                name        = "Porch Wall Switch"
                category    = "switch"
                rawCategory = "kg"
                productName = "2-Gang Touch Wall Switch"
                online      = $false
                room        = "Entryway"
                homeId      = "1001"
                model       = "TY-SW2-EU"
                ip          = "192.168.1.46"
                dataPoints  = @(
                    [ordered]@{ code = "switch_1"; label = "Porch Light"; type = "Boolean"; mode = "rw"; value = $false; spec = @{} },
                    [ordered]@{ code = "switch_2"; label = "Pathway Light"; type = "Boolean"; mode = "rw"; value = $false; spec = @{} }
                )
            }
            "demo_office_01" = [ordered]@{
                id          = "demo_office_01"
                name        = "Desk LED Strip"
                category    = "light"
                rawCategory = "dd"
                productName = "Addressable RGBIC Desk Strip"
                online      = $true
                room        = "Desk"
                homeId      = "1002"
                model       = "TY-STRIP-5M"
                ip          = "192.168.1.61"
                dataPoints  = @(
                    [ordered]@{ code = "switch_led"; label = "Power"; type = "Boolean"; mode = "rw"; value = $true; spec = @{} },
                    [ordered]@{ code = "work_mode"; label = "Mode"; type = "Enum"; mode = "rw"; value = "colour"; spec = @{ range = @("white", "colour", "scene", "music") } },
                    [ordered]@{ code = "bright_value_v2"; label = "Brightness"; type = "Integer"; mode = "rw"; value = 680; spec = @{ min = 10; max = 1000; step = 10; scale = 1; unit = "%" } },
                    [ordered]@{ code = "colour_data_v2"; label = "Color"; type = "Json"; mode = "rw"; value = '{"h":265,"s":880,"v":920}'; spec = @{ schema = "colour" } }
                )
            }
            "demo_office_02" = [ordered]@{
                id          = "demo_office_02"
                name        = "Studio Air Purifier"
                category    = "climate"
                rawCategory = "kj"
                productName = "HEPA Smart Air Purifier"
                online      = $true
                room        = "Studio"
                homeId      = "1002"
                model       = "TY-AIR-PRO"
                ip          = "192.168.1.62"
                dataPoints  = @(
                    [ordered]@{ code = "switch"; label = "Power"; type = "Boolean"; mode = "rw"; value = $true; spec = @{} },
                    [ordered]@{ code = "mode"; label = "Purifier Mode"; type = "Enum"; mode = "rw"; value = "auto"; spec = @{ range = @("auto", "sleep", "turbo", "manual") } },
                    [ordered]@{ code = "pm25"; label = "PM2.5 Air Quality"; type = "Integer"; mode = "ro"; value = 14; spec = @{ min = 0; max = 500; step = 1; scale = 0; unit = "µg/m³" } },
                    [ordered]@{ code = "filter_life"; label = "Filter Remaining"; type = "Integer"; mode = "ro"; value = 82; spec = @{ min = 0; max = 100; step = 1; scale = 0; unit = "%" } },
                    [ordered]@{ code = "child_lock"; label = "Child Lock"; type = "Boolean"; mode = "rw"; value = $false; spec = @{} }
                )
            }
        }
    }
}

$script:DemoState = New-DemoState

function Get-DefaultScenes {
    return @(
        [ordered]@{
            id          = "scene_movie"
            name        = "Movie Night"
            icon        = "film"
            description = "Dim living room bulb to cinema purple & close blinds"
            actions     = @(
                [ordered]@{ deviceId = "demo_bulb_01"; code = "switch_led"; value = $true },
                [ordered]@{ deviceId = "demo_bulb_01"; code = "work_mode"; value = "colour" },
                [ordered]@{ deviceId = "demo_bulb_01"; code = "bright_value_v2"; value = 220 },
                [ordered]@{ deviceId = "demo_bulb_01"; code = "colour_data_v2"; value = '{"h":270,"s":900,"v":650}' },
                [ordered]@{ deviceId = "demo_curtain_05"; code = "percent_control"; value = 0 }
            )
        },
        [ordered]@{
            id          = "scene_morning"
            name        = "Good Morning"
            icon        = "sun"
            description = "Open blinds, turn on coffee maker & bright warm lighting"
            actions     = @(
                [ordered]@{ deviceId = "demo_bulb_01"; code = "switch_led"; value = $true },
                [ordered]@{ deviceId = "demo_bulb_01"; code = "work_mode"; value = "white" },
                [ordered]@{ deviceId = "demo_bulb_01"; code = "bright_value_v2"; value = 900 },
                [ordered]@{ deviceId = "demo_plug_02"; code = "switch_1"; value = $true },
                [ordered]@{ deviceId = "demo_curtain_05"; code = "percent_control"; value = 100 }
            )
        },
        [ordered]@{
            id          = "scene_all_off"
            name        = "Goodnight / All Off"
            icon        = "moon"
            description = "Power down lights, coffee plug, and set eco climate"
            actions     = @(
                [ordered]@{ deviceId = "demo_bulb_01"; code = "switch_led"; value = $false },
                [ordered]@{ deviceId = "demo_plug_02"; code = "switch_1"; value = $false },
                [ordered]@{ deviceId = "demo_ac_03"; code = "mode"; value = "eco" },
                [ordered]@{ deviceId = "demo_office_01"; code = "switch_led"; value = $false }
            )
        }
    )
}

function Load-Scenes {
    if (Test-Path $ScenesFile) {
        try {
            $parsed = Get-Content -Path $ScenesFile -Raw -Encoding UTF8 | ConvertFrom-Json
            return @($parsed)
        } catch {
            Write-Warning "Failed to read scenes.local.json: $_"
        }
    }
    return @(Get-DefaultScenes)
}

function Save-Scenes($scenes) {
    $json = ConvertTo-Json -InputObject @($scenes) -Depth 10
    [System.IO.File]::WriteAllText($ScenesFile, $json, [System.Text.UTF8Encoding]::new($false))
}

$script:Scenes = Load-Scenes

function Apply-DemoCommands($device, $commands) {
    foreach ($cmd in $commands) {
        $code = [string]$cmd.code
        $val = $cmd.value
        $dp = $device.dataPoints | Where-Object { $_.code -eq $code } | Select-Object -First 1
        if ($null -ne $dp) {
            if ($dp.type -eq "Json" -and $val -isnot [string]) {
                $dp.value = ($val | ConvertTo-Json -Compress)
            } else {
                $dp.value = $val
            }
        } else {
            $inferred = "String"
            if ($val -is [bool]) { $inferred = "Boolean" }
            elseif ($val -is [int] -or $val -is [long] -or $val -is [double]) { $inferred = "Integer" }
            $device.dataPoints = @($device.dataPoints) + @([ordered]@{
                code  = $code
                label = (Format-DpLabel $code)
                type  = $inferred
                mode  = "rw"
                value = $val
                spec  = @{}
            })
        }

        # Realistic demo side-effects
        if ($device.id -eq "demo_plug_02" -and $code -eq "switch_1") {
            $pDp = $device.dataPoints | Where-Object { $_.code -eq "cur_power" } | Select-Object -First 1
            $cDp = $device.dataPoints | Where-Object { $_.code -eq "cur_current" } | Select-Object -First 1
            if ($val -eq $true) {
                if ($pDp) { $pDp.value = 1245 }
                if ($cDp) { $cDp.value = 540 }
            } else {
                if ($pDp) { $pDp.value = 0 }
                if ($cDp) { $cDp.value = 0 }
            }
        }
        if ($device.id -eq "demo_curtain_05") {
            $stateDp = $device.dataPoints | Where-Object { $_.code -eq "percent_state" } | Select-Object -First 1
            $ctrlDp = $device.dataPoints | Where-Object { $_.code -eq "percent_control" } | Select-Object -First 1
            if ($code -eq "percent_control" -and $stateDp) {
                $stateDp.value = [int]$val
            } elseif ($code -eq "control") {
                if ($val -eq "open") {
                    if ($ctrlDp) { $ctrlDp.value = 100 }
                    if ($stateDp) { $stateDp.value = 100 }
                } elseif ($val -eq "close") {
                    if ($ctrlDp) { $ctrlDp.value = 0 }
                    if ($stateDp) { $stateDp.value = 0 }
                }
            }
        }
    }
}

# ============================================================================
# Tuya IoT Cloud OpenAPI v2.0 Client (HMAC-SHA256)
# ============================================================================

function Get-Sha256Hex([string]$text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
        $hash = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hash).Replace("-", "").ToLowerInvariant())
    } finally {
        $sha.Dispose()
    }
}

function Get-HmacSha256Hex([string]$secret, [string]$message) {
    $keyBytes = [System.Text.Encoding]::UTF8.GetBytes($secret)
    $msgBytes = [System.Text.Encoding]::UTF8.GetBytes($message)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (,$keyBytes)
    try {
        $hash = $hmac.ComputeHash($msgBytes)
        return ([System.BitConverter]::ToString($hash).Replace("-", "").ToUpperInvariant())
    } finally {
        $hmac.Dispose()
    }
}

function Get-CanonicalUrl([string]$pathAndQuery) {
    $qIdx = $pathAndQuery.IndexOf("?")
    if ($qIdx -lt 0) { return $pathAndQuery }
    $path = $pathAndQuery.Substring(0, $qIdx)
    $query = $pathAndQuery.Substring($qIdx + 1)
    if ([string]::IsNullOrEmpty($query)) { return $path }
    $pairs = $query.Split("&") | Where-Object { $_ -ne "" } | ForEach-Object {
        $eq = $_.IndexOf("=")
        if ($eq -ge 0) {
            [PSCustomObject]@{ K = $_.Substring(0, $eq); Raw = $_ }
        } else {
            [PSCustomObject]@{ K = $_; Raw = $_ }
        }
    } | Sort-Object -Property K
    $sortedQuery = ($pairs | ForEach-Object { $_.Raw }) -join "&"
    return "${path}?${sortedQuery}"
}

function Get-UnixTimeMs {
    return [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
}

function Invoke-TuyaRawRequest {
    param(
        [string]$Method,
        [string]$PathAndQuery,
        [string]$BodyJson = "",
        [hashtable]$Cfg,
        [string]$AccessToken = ""
    )

    $region = if ($RegionHosts.ContainsKey($Cfg.region)) { $Cfg.region } else { "eu" }
    $baseUrl = $RegionHosts[$region]
    $canonical = Get-CanonicalUrl $PathAndQuery
    $fullUrl = "$baseUrl$canonical"
    $t = [string](Get-UnixTimeMs)
    $contentHash = Get-Sha256Hex $BodyJson
    $stringToSign = "$($Method.ToUpperInvariant())`n$contentHash`n`n$canonical"

    $signPayload = if ([string]::IsNullOrEmpty($AccessToken)) {
        "$($Cfg.accessId)$t$stringToSign"
    } else {
        "$($Cfg.accessId)$AccessToken$t$stringToSign"
    }
    $sign = Get-HmacSha256Hex -secret $Cfg.accessSecret -message $signPayload

    $req = New-Object System.Net.Http.HttpRequestMessage -ArgumentList ([System.Net.Http.HttpMethod]::new($Method.ToUpperInvariant())), $fullUrl
    $req.Headers.Add("client_id", $Cfg.accessId)
    $req.Headers.Add("sign", $sign)
    $req.Headers.Add("t", $t)
    $req.Headers.Add("sign_method", "HMAC-SHA256")
    if (-not [string]::IsNullOrEmpty($AccessToken)) {
        $req.Headers.Add("access_token", $AccessToken)
    }
    if (-not [string]::IsNullOrEmpty($BodyJson)) {
        $req.Content = New-Object System.Net.Http.StringContent($BodyJson, [System.Text.Encoding]::UTF8, "application/json")
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $resp = $HttpClient.SendAsync($req).GetAwaiter().GetResult()
        $respText = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $sw.Stop()
        $parsed = $null
        try { $parsed = $respText | ConvertFrom-Json } catch { $parsed = $null }
        return @{
            httpStatus = [int]$resp.StatusCode
            latencyMs  = [int]$sw.ElapsedMilliseconds
            raw        = $respText
            data       = $parsed
        }
    } finally {
        $req.Dispose()
    }
}

function Get-TuyaAccessToken($cfg, [switch]$ForceRefresh) {
    $cacheKey = "$($cfg.region)|$($cfg.accessId)|$($cfg.accessSecret)"
    $now = Get-UnixTimeMs
    if (-not $ForceRefresh -and $script:TokenCache.accessToken -and $script:TokenCache.cacheKey -eq $cacheKey -and $now -lt $script:TokenCache.expiresAt) {
        return @{ ok = $true; token = $script:TokenCache.accessToken; latencyMs = 0; expiresInSec = [int](($script:TokenCache.expiresAt - $now) / 1000) }
    }

    if ([string]::IsNullOrWhiteSpace($cfg.accessId) -or [string]::IsNullOrWhiteSpace($cfg.accessSecret)) {
        return @{ ok = $false; error = "Tuya Access ID and Access Secret are not configured." }
    }

    $res = Invoke-TuyaRawRequest -Method "GET" -PathAndQuery "/v1.0/token?grant_type=1" -Cfg $cfg
    if ($null -eq $res.data) {
        return @{ ok = $false; error = "Invalid response from Tuya Cloud (HTTP $($res.httpStatus))."; latencyMs = $res.latencyMs }
    }
    if ($res.data.success -ne $true) {
        return @{
            ok        = $false
            error     = "Tuya Auth Error [$($res.data.code)]: $($res.data.msg)"
            tuyaCode  = $res.data.code
            latencyMs = $res.latencyMs
        }
    }

    $token = [string]$res.data.result.access_token
    $expireSec = [int]$res.data.result.expire_time
    $script:TokenCache.accessToken = $token
    $script:TokenCache.expiresAt = $now + (($expireSec - 60) * 1000)
    $script:TokenCache.cacheKey = $cacheKey

    return @{
        ok           = $true
        token        = $token
        uid          = $res.data.result.uid
        expireTime   = $expireSec
        latencyMs    = $res.latencyMs
    }
}

function Invoke-TuyaApi {
    param(
        [string]$Method,
        [string]$PathAndQuery,
        $BodyObj = $null,
        [hashtable]$Cfg
    )

    $tok = Get-TuyaAccessToken $Cfg
    if (-not $tok.ok) { return $tok }

    $bodyJson = if ($null -ne $BodyObj) { ($BodyObj | ConvertTo-Json -Depth 10 -Compress) } else { "" }
    $res = Invoke-TuyaRawRequest -Method $Method -PathAndQuery $PathAndQuery -BodyJson $bodyJson -Cfg $Cfg -AccessToken $tok.token

    # Retry once if token expired (code 1010)
    if ($null -ne $res.data -and $res.data.success -ne $true -and "$($res.data.code)" -eq "1010") {
        $tok = Get-TuyaAccessToken $Cfg -ForceRefresh
        if (-not $tok.ok) { return $tok }
        $res = Invoke-TuyaRawRequest -Method $Method -PathAndQuery $PathAndQuery -BodyJson $bodyJson -Cfg $Cfg -AccessToken $tok.token
    }

    if ($null -eq $res.data) {
        return @{ ok = $false; error = "Empty or non-JSON response from Tuya (HTTP $($res.httpStatus))."; latencyMs = $res.latencyMs }
    }
    if ($res.data.success -ne $true) {
        return @{
            ok        = $false
            error     = "Tuya API Error [$($res.data.code)]: $($res.data.msg)"
            tuyaCode  = $res.data.code
            latencyMs = $res.latencyMs
        }
    }

    return @{ ok = $true; result = $res.data.result; latencyMs = $res.latencyMs }
}

function Map-TuyaCategory([string]$code) {
    switch ($code) {
        { $_ -in @("dj", "dd", "fwl", "dc", "xdd", "fwd", "gyd", "tyndj", "ykq", "mbd") } { return "light" }
        { $_ -in @("cz", "pc") } { return "plug" }
        { $_ -in @("kg", "tdq", "cjkg", "wxkg") } { return "switch" }
        { $_ -in @("wk", "kt", "ktkzq", "kj", "jsq", "cs", "fs", "qn") } { return "climate" }
        { $_ -in @("wsdcg", "pir", "mcs", "ywbj", "rqbj", "sj", "ldcg", "co2bj", "pm25") } { return "sensor" }
        { $_ -in @("cl", "clkg", "mc") } { return "curtain" }
        { $_ -in @("sp", "ms", "jtmspro") } { return "security" }
        default { return "other" }
    }
}

function Format-DpLabel([string]$code) {
    $known = @{
        switch_led         = "Power"
        switch_1           = "Switch 1"
        switch_2           = "Switch 2"
        switch_3           = "Switch 3"
        switch_4           = "Switch 4"
        switch_5           = "Switch 5"
        switch_6           = "Switch 6"
        switch_usb1        = "USB 1"
        switch_usb2        = "USB 2"
        switch             = "Power"
        work_mode          = "Work Mode"
        bright_value       = "Brightness"
        bright_value_v2    = "Brightness"
        temp_value         = "Color Temp"
        temp_value_v2      = "Color Temp"
        colour_data        = "Color"
        colour_data_v2     = "Color"
        countdown_1        = "Countdown Timer"
        cur_power          = "Live Power"
        cur_voltage        = "Voltage"
        cur_current        = "Current"
        relay_status       = "Power-On State"
        temp_set           = "Target Temp"
        temp_current       = "Current Temp"
        va_temperature     = "Temperature"
        va_humidity        = "Humidity"
        battery_percentage = "Battery"
        fan_speed_enum     = "Fan Speed"
        percent_control    = "Open Position"
        percent_state      = "Current Position"
        child_lock         = "Child Lock"
        pm25               = "PM2.5"
        filter_life        = "Filter Life"
    }
    if ($known.ContainsKey($code)) { return $known[$code] }
    $parts = $code.Split("_") | Where-Object { $_ -ne "" } | ForEach-Object {
        $_.Substring(0, 1).ToUpper() + $_.Substring(1)
    }
    return ($parts -join " ")
}

function Get-CloudDeviceSpec([string]$deviceId, $cfg) {
    if ($script:SpecCache.ContainsKey($deviceId)) {
        return $script:SpecCache[$deviceId]
    }
    $res = Invoke-TuyaApi -Method "GET" -PathAndQuery "/v1.0/iot-03/devices/$deviceId/specification" -Cfg $cfg
    if ($res.ok -and $null -ne $res.result) {
        $script:SpecCache[$deviceId] = $res.result
        return $res.result
    }
    return $null
}

function Build-NormalizedCloudDevice($rawDev, $spec, $statusList, [string]$roomName = "General", [string]$homeId = "cloud_default") {
    $statusMap = @{}
    if ($null -ne $statusList) {
        foreach ($st in @($statusList)) {
            if ($null -ne $st -and $null -ne $st.code) {
                $statusMap[[string]$st.code] = $st.value
            }
        }
    } elseif ($null -ne $rawDev.status) {
        foreach ($st in @($rawDev.status)) {
            if ($null -ne $st -and $null -ne $st.code) {
                $statusMap[[string]$st.code] = $st.value
            }
        }
    }

    $dpCustomNames = @{}
    $rawDpNames = if ($null -ne $rawDev.dpName) { $rawDev.dpName } elseif ($null -ne $rawDev.dp_name) { $rawDev.dp_name } else { $null }
    if ($null -ne $rawDpNames) {
        foreach ($prop in $rawDpNames.PSObject.Properties) {
            if (-not [string]::IsNullOrWhiteSpace([string]$prop.Value)) {
                $dpCustomNames[[string]$prop.Name] = [string]$prop.Value
            }
        }
    }

    $dps = New-Object System.Collections.ArrayList
    $seen = @{}

    if ($null -ne $spec) {
        foreach ($fn in @($spec.functions)) {
            if ($null -eq $fn -or [string]::IsNullOrEmpty([string]$fn.code)) { continue }
            $code = [string]$fn.code
            $seen[$code] = $true
            $parsedSpec = @{}
            if ($fn.values) {
                try {
                    $vObj = if ($fn.values -is [string]) { $fn.values | ConvertFrom-Json } else { $fn.values }
                    if ($fn.type -eq "Integer") {
                        $parsedSpec = @{
                            min   = if ($null -ne $vObj.min) { [int]$vObj.min } else { 0 }
                            max   = if ($null -ne $vObj.max) { [int]$vObj.max } else { 100 }
                            step  = if ($null -ne $vObj.step -and [int]$vObj.step -gt 0) { [int]$vObj.step } else { 1 }
                            scale = if ($null -ne $vObj.scale) { [int]$vObj.scale } else { 0 }
                            unit  = if ($null -ne $vObj.unit) { [string]$vObj.unit } else { "" }
                        }
                    } elseif ($fn.type -eq "Enum" -and $null -ne $vObj.range) {
                        $parsedSpec = @{ range = @($vObj.range) }
                    } elseif ($fn.type -eq "Json" -and ($code -like "colour_data*")) {
                        $parsedSpec = @{ schema = "colour" }
                    }
                } catch {}
            }
            $val = if ($statusMap.ContainsKey($code)) { $statusMap[$code] } else { $null }
            $dpIdKey = if ($null -ne $fn.dp_id) { [string]$fn.dp_id } else { "" }
            $resolvedLabel = if ($dpCustomNames.ContainsKey($code)) {
                $dpCustomNames[$code]
            } elseif ($dpIdKey -and $dpCustomNames.ContainsKey($dpIdKey)) {
                $dpCustomNames[$dpIdKey]
            } elseif ($fn.name) {
                [string]$fn.name
            } else {
                Format-DpLabel $code
            }
            [void]$dps.Add([ordered]@{
                code  = $code
                label = $resolvedLabel
                type  = [string]$fn.type
                mode  = "rw"
                value = $val
                spec  = $parsedSpec
            })
        }

        foreach ($stSpec in @($spec.status)) {
            if ($null -eq $stSpec -or [string]::IsNullOrEmpty([string]$stSpec.code)) { continue }
            $code = [string]$stSpec.code
            if ($seen.ContainsKey($code)) { continue }
            $seen[$code] = $true
            $parsedSpec = @{}
            if ($stSpec.values) {
                try {
                    $vObj = if ($stSpec.values -is [string]) { $stSpec.values | ConvertFrom-Json } else { $stSpec.values }
                    if ($stSpec.type -eq "Integer") {
                        $parsedSpec = @{
                            min   = if ($null -ne $vObj.min) { [int]$vObj.min } else { 0 }
                            max   = if ($null -ne $vObj.max) { [int]$vObj.max } else { 100 }
                            step  = if ($null -ne $vObj.step -and [int]$vObj.step -gt 0) { [int]$vObj.step } else { 1 }
                            scale = if ($null -ne $vObj.scale) { [int]$vObj.scale } else { 0 }
                            unit  = if ($null -ne $vObj.unit) { [string]$vObj.unit } else { "" }
                        }
                    } elseif ($stSpec.type -eq "Enum" -and $null -ne $vObj.range) {
                        $parsedSpec = @{ range = @($vObj.range) }
                    }
                } catch {}
            }
            $val = if ($statusMap.ContainsKey($code)) { $statusMap[$code] } else { $null }
            [void]$dps.Add([ordered]@{
                code  = $code
                label = if ($stSpec.name) { [string]$stSpec.name } else { Format-DpLabel $code }
                type  = [string]$stSpec.type
                mode  = "ro"
                value = $val
                spec  = $parsedSpec
            })
        }
    }

    # Include any remaining status codes not in spec
    foreach ($code in $statusMap.Keys) {
        if ($seen.ContainsKey($code)) { continue }
        $val = $statusMap[$code]
        $type = "String"
        if ($val -is [bool]) { $type = "Boolean" }
        elseif ($val -is [int] -or $val -is [long] -or $val -is [double]) { $type = "Integer" }
        $mode = if ($code -like "switch*") { "rw" } else { "ro" }
        [void]$dps.Add([ordered]@{
            code  = $code
            label = Format-DpLabel $code
            type  = $type
            mode  = $mode
            value = $val
            spec  = @{}
        })
    }

    $devId = if ($rawDev.id) { [string]$rawDev.id } else { [string]$rawDev.device_id }
    $rawCat = if ($rawDev.category) { [string]$rawDev.category } else { "other" }
    $isOnline = if ($null -ne $rawDev.online) { [bool]$rawDev.online } elseif ($null -ne $rawDev.is_online) { [bool]$rawDev.is_online } else { $false }

    return [ordered]@{
        id          = $devId
        name        = if ($rawDev.customName) { [string]$rawDev.customName } elseif ($rawDev.name) { [string]$rawDev.name } else { $devId }
        category    = Map-TuyaCategory $rawCat
        rawCategory = $rawCat
        productName = if ($rawDev.product_name) { [string]$rawDev.product_name } elseif ($rawDev.productName) { [string]$rawDev.productName } else { $rawCat }
        online      = $isOnline
        room        = $roomName
        homeId      = $homeId
        model       = if ($rawDev.model) { [string]$rawDev.model } else { "" }
        ip          = if ($rawDev.ip) { [string]$rawDev.ip } else { "" }
        icon        = if ($rawDev.icon) { [string]$rawDev.icon } else { "" }
        dataPoints  = @($dps.ToArray())
    }
}

function Get-CloudHomes($cfg) {
    if (-not [string]::IsNullOrWhiteSpace($cfg.uid)) {
        $res = Invoke-TuyaApi -Method "GET" -PathAndQuery "/v1.0/users/$($cfg.uid)/homes" -Cfg $cfg
        if ($res.ok -and $null -ne $res.result) {
            $homes = @()
            foreach ($h in @($res.result)) {
                $homes += [ordered]@{
                    id      = [string]$h.home_id
                    name    = [string]$h.name
                    geoName = if ($h.geo_name) { [string]$h.geo_name } else { "Tuya Cloud" }
                }
            }
            if ($homes.Count -gt 0) { return @{ ok = $true; homes = $homes } }
        }
    }
    return @{
        ok    = $true
        homes = @([ordered]@{ id = "cloud_all"; name = "All Tuya Cloud Devices"; geoName = $cfg.region.ToUpper() })
    }
}

function Get-CloudDevices($cfg, [string]$homeId = "") {
    $rawDevices = @()
    $roomByDevId = @{}

    if ($homeId -and $homeId -ne "cloud_all" -and -not [string]::IsNullOrWhiteSpace($cfg.uid)) {
        $res = Invoke-TuyaApi -Method "GET" -PathAndQuery "/v1.0/homes/$homeId/devices" -Cfg $cfg
        if ($res.ok -and $null -ne $res.result) {
            $rawDevices = @($res.result)
        }
        # Optional room enrichment
        $roomsRes = Invoke-TuyaApi -Method "GET" -PathAndQuery "/v1.0/homes/$homeId/rooms" -Cfg $cfg
        if ($roomsRes.ok -and $null -ne $roomsRes.result -and $null -ne $roomsRes.result.rooms) {
            foreach ($rm in @($roomsRes.result.rooms)) {
                $rmDevs = Invoke-TuyaApi -Method "GET" -PathAndQuery "/v1.0/homes/$homeId/rooms/$($rm.room_id)/devices" -Cfg $cfg
                if ($rmDevs.ok -and $null -ne $rmDevs.result) {
                    foreach ($rd in @($rmDevs.result)) {
                        $roomByDevId[[string]$rd.id] = [string]$rm.name
                    }
                }
            }
        }
    }

    if ($rawDevices.Count -eq 0) {
        if (-not [string]::IsNullOrWhiteSpace($cfg.uid)) {
            $res = Invoke-TuyaApi -Method "GET" -PathAndQuery "/v1.0/users/$($cfg.uid)/devices" -Cfg $cfg
            if (-not $res.ok) { return $res }
            $rawDevices = @($res.result)
        } else {
            $res = Invoke-TuyaApi -Method "GET" -PathAndQuery "/v2.0/cloud/thing/device?page_size=20" -Cfg $cfg
            if (-not $res.ok) { return $res }
            $rawDevices = @($res.result)
        }
    }

    $normalized = @()
    foreach ($rd in $rawDevices) {
        $devId = if ($rd.id) { [string]$rd.id } else { [string]$rd.device_id }
        if ([string]::IsNullOrEmpty($devId)) { continue }
        $spec = Get-CloudDeviceSpec -deviceId $devId -cfg $cfg
        $statusRes = Invoke-TuyaApi -Method "GET" -PathAndQuery "/v1.0/iot-03/devices/$devId/status" -Cfg $cfg
        $statusList = if ($statusRes.ok) { $statusRes.result } else { $rd.status }
        $roomName = if ($roomByDevId.ContainsKey($devId)) { $roomByDevId[$devId] } else { "General" }
        $resolvedHomeId = if ([string]::IsNullOrWhiteSpace($homeId)) { "cloud_all" } else { $homeId }
        $normalized += (Build-NormalizedCloudDevice -rawDev $rd -spec $spec -statusList $statusList -roomName $roomName -homeId $resolvedHomeId)
    }
    return @{ ok = $true; devices = $normalized }
}

# ============================================================================
# Tuya Device Sharing SDK (Home Assistant-style User Code + QR Code Login)
# ============================================================================

function Get-Md5HexLower([string]$text) {
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
        $hash = $md5.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hash).Replace("-", "").ToLowerInvariant())
    } finally {
        $md5.Dispose()
    }
}

function Get-HmacSha256HexLower([string]$keyText, [string]$message) {
    $keyBytes = [System.Text.Encoding]::UTF8.GetBytes($keyText)
    $msgBytes = [System.Text.Encoding]::UTF8.GetBytes($message)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (,$keyBytes)
    try {
        $hash = $hmac.ComputeHash($msgBytes)
        return ([System.BitConverter]::ToString($hash).Replace("-", "").ToLowerInvariant())
    } finally {
        $hmac.Dispose()
    }
}

function Start-TuyaQrLogin([string]$userCode, [string]$clientId = $DefaultSharingClientId, [string]$schema = $DefaultSharingSchema) {
    $uc = $userCode.Trim()
    if ([string]::IsNullOrWhiteSpace($uc)) {
        return @{ ok = $false; error = "User Code is required (find it in Smart Life -> Me -> Settings -> Account and Security)." }
    }
    $qClient = [System.Uri]::EscapeDataString($clientId)
    $qUser = [System.Uri]::EscapeDataString($uc)
    $qSchema = [System.Uri]::EscapeDataString($schema)
    $url = "${SharingGateway}/v1.0/m/life/home-assistant/qrcode/tokens?clientid=${qClient}&usercode=${qUser}&schema=${qSchema}"

    $req = New-Object System.Net.Http.HttpRequestMessage -ArgumentList ([System.Net.Http.HttpMethod]::Post), $url
    try {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $resp = $HttpClient.SendAsync($req).GetAwaiter().GetResult()
        $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $sw.Stop()
        $data = $null
        try { $data = $text | ConvertFrom-Json } catch {}
        if ($null -eq $data) {
            return @{ ok = $false; error = "Unexpected response from Tuya QR gateway (HTTP $([int]$resp.StatusCode))."; latencyMs = [int]$sw.ElapsedMilliseconds }
        }
        if ($data.success -ne $true -or $null -eq $data.result -or [string]::IsNullOrWhiteSpace([string]$data.result.qrcode)) {
            $errMsg = if ($data.msg) { "Tuya QR Error [$($data.code)]: $($data.msg)" } else { "Failed to generate QR code. Check that your User Code is correct." }
            return @{ ok = $false; error = $errMsg; tuyaCode = $data.code; latencyMs = [int]$sw.ElapsedMilliseconds }
        }
        $qrToken = [string]$data.result.qrcode
        return @{
            ok           = $true
            qrToken      = $qrToken
            qrPayload    = "tuyaSmart--qrLogin?token=${qrToken}"
            userCode     = $uc
            expiresInSec = 180
            latencyMs    = [int]$sw.ElapsedMilliseconds
        }
    } catch {
        return @{ ok = $false; error = "Could not reach Tuya QR gateway (${SharingGateway}): $($_.Exception.Message)" }
    } finally {
        $req.Dispose()
    }
}

function Poll-TuyaQrLogin([string]$qrToken, [string]$userCode, [string]$clientId = $DefaultSharingClientId) {
    $qTok = [System.Uri]::EscapeDataString($qrToken.Trim())
    $qClient = [System.Uri]::EscapeDataString($clientId)
    $qUser = [System.Uri]::EscapeDataString($userCode.Trim())
    $url = "${SharingGateway}/v1.0/m/life/home-assistant/qrcode/tokens/${qTok}?clientid=${qClient}&usercode=${qUser}"

    $req = New-Object System.Net.Http.HttpRequestMessage -ArgumentList ([System.Net.Http.HttpMethod]::Get), $url
    try {
        $resp = $HttpClient.SendAsync($req).GetAwaiter().GetResult()
        $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $data = $null
        try { $data = $text | ConvertFrom-Json } catch {}
        if ($null -eq $data) {
            return @{ ok = $false; status = "error"; error = "Invalid response from Tuya gateway (HTTP $([int]$resp.StatusCode))." }
        }

        if ($data.success -eq $true -and $null -ne $data.result -and -not [string]::IsNullOrWhiteSpace([string]$data.result.access_token)) {
            $res = $data.result
            $expireSec = if ($null -ne $res.expire_time) { [int]$res.expire_time } else { 7200 }
            $serverT = if ($null -ne $data.t) { [int64]$data.t } else { Get-UnixTimeMs }
            $endpoint = if ($res.endpoint) { ([string]$res.endpoint).TrimEnd("/") } else { $SharingGateway }
            return @{
                ok           = $true
                status       = "confirmed"
                endpoint     = $endpoint
                terminalId   = [string]$res.terminal_id
                uid          = [string]$res.uid
                username     = if ($res.username) { [string]$res.username } else { [string]$res.uid }
                accessToken  = [string]$res.access_token
                refreshToken = [string]$res.refresh_token
                serverT      = $serverT
                expireTime   = $expireSec
            }
        }

        $msg = if ($data.msg) { [string]$data.msg } else { "Not confirmed yet" }
        $codeStr = "$($data.code)"
        return @{
            ok       = $true
            status   = "pending"
            message  = $msg
            tuyaCode = $codeStr
        }
    } catch {
        return @{ ok = $false; status = "error"; error = "Network error polling Tuya QR login: $($_.Exception.Message)" }
    } finally {
        $req.Dispose()
    }
}

function Invoke-SharingRawRequest {
    param(
        [string]$Method,
        [string]$Path,
        $ParamsObj = $null,
        $BodyObj = $null,
        [hashtable]$Cfg
    )

    $endpoint = if (-not [string]::IsNullOrWhiteSpace($Cfg.sharingEndpoint)) { $Cfg.sharingEndpoint.TrimEnd("/") } else { $SharingGateway }
    $clientId = if (-not [string]::IsNullOrWhiteSpace($Cfg.sharingClientId)) { $Cfg.sharingClientId } else { $DefaultSharingClientId }
    $refreshToken = [string]$Cfg.sharingRefreshToken
    if ([string]::IsNullOrWhiteSpace($refreshToken)) {
        return @{ ok = $false; error = "Tuya QR sharing session is not connected. Please scan the QR code to sign in." }
    }

    # Exact tuya_sharing/customerapi.py key derivation:
    # hash_key = md5(rid + refresh_token).hexdigest()
    # secret   = hmac_sha256(key=rid, msg=hash_key).hexdigest()[:16]
    $rid = [Guid]::NewGuid().ToString()
    $t = [string](Get-UnixTimeMs)
    $hashKey = Get-Md5HexLower "${rid}${refreshToken}"
    $secretKey = (Get-HmacSha256HexLower -keyText $rid -message $hashKey).Substring(0, 16)

    $queryEnc = ""
    $fullUrl = "${endpoint}${Path}"
    if ($null -ne $ParamsObj -and $ParamsObj.Count -gt 0) {
        $qJson = ConvertTo-Json -InputObject $ParamsObj -Depth 10 -Compress
        $queryEnc = [TuyaAesGcm]::EncryptTuya($qJson, $secretKey)
        $sep = if ($Path.Contains("?")) { "&" } else { "?" }
        $fullUrl = "${fullUrl}${sep}encdata=$([System.Uri]::EscapeDataString($queryEnc))"
    }

    $bodyEnc = ""
    $wireBody = ""
    if ($null -ne $BodyObj) {
        $bJson = ConvertTo-Json -InputObject $BodyObj -Depth 10 -Compress
        $bodyEnc = [TuyaAesGcm]::EncryptTuya($bJson, $secretKey)
        $wireBody = ConvertTo-Json -InputObject ([ordered]@{ encdata = $bodyEnc }) -Compress
    }

    $headers = [ordered]@{
        "X-appKey"    = $clientId
        "X-requestId" = $rid
        "X-sid"       = ""
        "X-time"      = $t
    }
    if (-not [string]::IsNullOrWhiteSpace($Cfg.sharingAccessToken)) {
        $headers["X-token"] = [string]$Cfg.sharingAccessToken
    }

    $signParts = @()
    foreach ($hk in @("X-appKey", "X-requestId", "X-sid", "X-time", "X-token")) {
        if ($headers.Contains($hk) -and -not [string]::IsNullOrEmpty($headers[$hk])) {
            $signParts += "${hk}=$($headers[$hk])"
        }
    }
    $signStr = ($signParts -join "||")
    if (-not [string]::IsNullOrEmpty($queryEnc)) { $signStr += $queryEnc }
    if (-not [string]::IsNullOrEmpty($bodyEnc)) { $signStr += $bodyEnc }
    $sign = Get-HmacSha256HexLower -keyText $hashKey -message $signStr

    $req = New-Object System.Net.Http.HttpRequestMessage -ArgumentList ([System.Net.Http.HttpMethod]::new($Method.ToUpperInvariant())), $fullUrl
    foreach ($hk in $headers.Keys) {
        $req.Headers.TryAddWithoutValidation($hk, $headers[$hk]) | Out-Null
    }
    $req.Headers.TryAddWithoutValidation("X-sign", $sign) | Out-Null
    if (-not [string]::IsNullOrEmpty($wireBody)) {
        $req.Content = New-Object System.Net.Http.StringContent($wireBody, [System.Text.Encoding]::UTF8, "application/json")
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $resp = $HttpClient.SendAsync($req).GetAwaiter().GetResult()
        $respText = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $sw.Stop()
        $parsed = $null
        try { $parsed = $respText | ConvertFrom-Json } catch {}
        if ($null -eq $parsed) {
            return @{ ok = $false; error = "Invalid response from Tuya Sharing API (HTTP $([int]$resp.StatusCode))."; latencyMs = [int]$sw.ElapsedMilliseconds }
        }
        if ($parsed.success -ne $true) {
            return @{
                ok        = $false
                error     = "Tuya Sharing Error [$($parsed.code)]: $($parsed.msg)"
                tuyaCode  = "$($parsed.code)"
                latencyMs = [int]$sw.ElapsedMilliseconds
            }
        }

        $resVal = $parsed.result
        if ($resVal -is [string] -and -not [string]::IsNullOrWhiteSpace($resVal)) {
            try {
                $decText = [TuyaAesGcm]::DecryptTuya($resVal, $secretKey)
                try { $resVal = $decText | ConvertFrom-Json } catch { $resVal = $decText }
            } catch {
                # Keep raw string if unencrypted
            }
        }
        return @{ ok = $true; result = $resVal; serverT = $parsed.t; latencyMs = [int]$sw.ElapsedMilliseconds }
    } catch {
        $sw.Stop()
        return @{ ok = $false; error = "Tuya Sharing request failed: $($_.Exception.Message)"; latencyMs = [int]$sw.ElapsedMilliseconds }
    } finally {
        $req.Dispose()
    }
}

function Refresh-SharingToken($cfg) {
    if ([string]::IsNullOrWhiteSpace($cfg.sharingRefreshToken)) {
        return @{ ok = $false; error = "Refresh token missing. Please scan the QR code again." }
    }
    $r = Invoke-SharingRawRequest -Method "GET" -Path "/v1.0/m/token/$($cfg.sharingRefreshToken)" -Cfg $cfg
    if (-not $r.ok -or $null -eq $r.result) { return $r }

    $res = $r.result
    $newAccess = if ($res.accessToken) { [string]$res.accessToken } elseif ($res.access_token) { [string]$res.access_token } else { "" }
    $newRefresh = if ($res.refreshToken) { [string]$res.refreshToken } elseif ($res.refresh_token) { [string]$res.refresh_token } else { "" }
    $newUid = if ($res.uid) { [string]$res.uid } else { "" }
    $expireSec = if ($null -ne $res.expireTime) { [int]$res.expireTime } elseif ($null -ne $res.expire_time) { [int]$res.expire_time } else { 7200 }
    if ($newAccess) { $cfg.sharingAccessToken = $newAccess }
    if ($newRefresh) { $cfg.sharingRefreshToken = $newRefresh }
    if ($newUid) { $cfg.sharingUid = $newUid }
    $baseT = if ($null -ne $r.serverT) { [int64]$r.serverT } else { Get-UnixTimeMs }
    $cfg.sharingExpiresAt = $baseT + ($expireSec * 1000)
    Save-AppConfig $cfg
    return @{ ok = $true }
}

function Invoke-SharingApi {
    param(
        [string]$Method,
        [string]$Path,
        $ParamsObj = $null,
        $BodyObj = $null,
        [hashtable]$Cfg
    )

    $now = Get-UnixTimeMs
    if ($Cfg.sharingExpiresAt -gt 0 -and ($Cfg.sharingExpiresAt - $now) -lt 300000) {
        [void](Refresh-SharingToken $Cfg)
    }

    $res = Invoke-SharingRawRequest -Method $Method -Path $Path -ParamsObj $ParamsObj -BodyObj $BodyObj -Cfg $Cfg
    if (-not $res.ok -and ($res.tuyaCode -eq "1010" -or $res.error -match "token is invalid|token is expired")) {
        $ref = Refresh-SharingToken $Cfg
        if ($ref.ok) {
            $res = Invoke-SharingRawRequest -Method $Method -Path $Path -ParamsObj $ParamsObj -BodyObj $BodyObj -Cfg $Cfg
        }
    }
    return $res
}

function Get-SharingHomes($cfg) {
    $res = Invoke-SharingApi -Method "GET" -Path "/v1.0/m/life/users/homes" -Cfg $cfg
    if (-not $res.ok) { return $res }
    $homes = @()
    foreach ($h in @($res.result)) {
        if ($null -eq $h) { continue }
        $hid = if ($null -ne $h.ownerId) { [string]$h.ownerId } elseif ($null -ne $h.homeId) { [string]$h.homeId } elseif ($null -ne $h.home_id) { [string]$h.home_id } else { [string]$h.id }
        $homes += [ordered]@{
            id      = $hid
            name    = if ($h.name) { [string]$h.name } else { "My Home" }
            geoName = if ($h.geoName) { [string]$h.geoName } elseif ($h.geo_name) { [string]$h.geo_name } else { "Smart Life" }
        }
    }
    if ($homes.Count -eq 0) {
        $homes += [ordered]@{ id = "sharing_all"; name = "My Tuya Home"; geoName = "Smart Life" }
    }
    return @{ ok = $true; homes = $homes }
}

function Get-SharingDeviceSpec([string]$deviceId, $cfg) {
    $cacheKey = "sh:$deviceId"
    if ($script:SpecCache.ContainsKey($cacheKey)) {
        return $script:SpecCache[$cacheKey]
    }
    $res = Invoke-SharingApi -Method "GET" -Path "/v1.1/m/life/$deviceId/specifications" -Cfg $cfg
    if ($res.ok -and $null -ne $res.result) {
        $script:SpecCache[$cacheKey] = $res.result
        return $res.result
    }
    return $null
}

function Get-SharingDevices($cfg, [string]$homeId = "") {
    $targetHomeIds = @()
    if (-not [string]::IsNullOrWhiteSpace($homeId) -and $homeId -ne "all" -and $homeId -ne "sharing_all") {
        $targetHomeIds += $homeId
    } else {
        $hRes = Get-SharingHomes $cfg
        if (-not $hRes.ok) { return $hRes }
        foreach ($h in @($hRes.homes)) {
            if ($h.id -and $h.id -ne "sharing_all") { $targetHomeIds += $h.id }
        }
    }

    $normalized = @()
    $seenIds = @{}
    foreach ($hid in $targetHomeIds) {
        $res = Invoke-SharingApi -Method "GET" -Path "/v1.0/m/life/ha/home/devices" -ParamsObj ([ordered]@{ homeId = $hid }) -Cfg $cfg
        if (-not $res.ok) { return $res }
        foreach ($rd in @($res.result)) {
            if ($null -eq $rd) { continue }
            $devId = if ($rd.id) { [string]$rd.id } else { [string]$rd.device_id }
            if ([string]::IsNullOrEmpty($devId) -or $seenIds.ContainsKey($devId)) { continue }
            $seenIds[$devId] = $true
            $spec = Get-SharingDeviceSpec -deviceId $devId -cfg $cfg
            $statusList = $rd.status
            $roomName = if ($rd.roomName) { [string]$rd.roomName } else { "General" }
            $normalized += (Build-NormalizedCloudDevice -rawDev $rd -spec $spec -statusList $statusList -roomName $roomName -homeId $hid)
        }
    }
    return @{ ok = $true; devices = $normalized }
}

# ============================================================================
# HTTP Helpers (Pure TCP Socket HTTP/1.1 — works without admin or http.sys)
# ============================================================================

function Get-StatusText([int]$code) {
    switch ($code) {
        200 { return "OK" }
        201 { return "Created" }
        204 { return "No Content" }
        400 { return "Bad Request" }
        404 { return "Not Found" }
        409 { return "Conflict" }
        500 { return "Internal Server Error" }
        502 { return "Bad Gateway" }
        default { return "OK" }
    }
}

function Write-HttpResponse($response, [int]$statusCode, [string]$contentType, [byte[]]$bodyBytes, [string]$cacheControl = "no-store") {
    $statusText = Get-StatusText $statusCode
    $headerText = "HTTP/1.1 $statusCode $statusText`r`n" +
                  "Content-Type: $contentType`r`n" +
                  "Content-Length: $($bodyBytes.Length)`r`n" +
                  "Cache-Control: $cacheControl`r`n" +
                  "Connection: close`r`n`r`n"
    $headerBytes = [System.Text.Encoding]::ASCII.GetBytes($headerText)
    $response.Stream.Write($headerBytes, 0, $headerBytes.Length)
    if ($bodyBytes.Length -gt 0) {
        $response.Stream.Write($bodyBytes, 0, $bodyBytes.Length)
    }
    $response.Stream.Flush()
}

function Send-Json($response, [int]$statusCode, $payload) {
    $json = ConvertTo-Json -InputObject $payload -Depth 12
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    Write-HttpResponse -response $response -statusCode $statusCode -contentType "application/json; charset=utf-8" -bodyBytes $bytes -cacheControl "no-store"
}

function Read-JsonBody($request) {
    $text = $request.BodyText
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    return ($text | ConvertFrom-Json)
}

function Get-MimeType([string]$filePath) {
    switch ([System.IO.Path]::GetExtension($filePath).ToLowerInvariant()) {
        ".html" { return "text/html; charset=utf-8" }
        ".css"  { return "text/css; charset=utf-8" }
        ".js"   { return "application/javascript; charset=utf-8" }
        ".json" { return "application/json; charset=utf-8" }
        ".svg"  { return "image/svg+xml" }
        ".png"  { return "image/png" }
        ".ico"  { return "image/x-icon" }
        default { return "application/octet-stream" }
    }
}

function Serve-Static($response, [string]$urlPath) {
    $rel = if ($urlPath -eq "/" -or [string]::IsNullOrEmpty($urlPath)) { "index.html" } else { $urlPath.TrimStart("/") }
    $rel = $rel.Replace("/", [System.IO.Path]::DirectorySeparatorChar)
    $full = [System.IO.Path]::GetFullPath((Join-Path $PublicDir $rel))
    $pubFull = [System.IO.Path]::GetFullPath($PublicDir)
    if (-not $full.StartsWith($pubFull, [StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path $full -PathType Leaf)) {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes("Not Found")
        Write-HttpResponse -response $response -statusCode 404 -contentType "text/plain; charset=utf-8" -bodyBytes $bytes -cacheControl "no-store"
        return
    }
    $bytes = [System.IO.File]::ReadAllBytes($full)
    Write-HttpResponse -response $response -statusCode 200 -contentType (Get-MimeType $full) -bodyBytes $bytes -cacheControl "no-cache"
}

function Parse-QueryString([string]$query) {
    $map = @{}
    if ([string]::IsNullOrWhiteSpace($query)) { return $map }
    foreach ($pair in $query.Split("&")) {
        if ([string]::IsNullOrEmpty($pair)) { continue }
        $eq = $pair.IndexOf("=")
        if ($eq -ge 0) {
            $k = [System.Uri]::UnescapeDataString($pair.Substring(0, $eq).Replace("+", " "))
            $v = [System.Uri]::UnescapeDataString($pair.Substring($eq + 1).Replace("+", " "))
            $map[$k] = $v
        } else {
            $map[[System.Uri]::UnescapeDataString($pair)] = ""
        }
    }
    return $map
}

function Read-HttpRequest($stream) {
    if ($stream.CanTimeout) { $stream.ReadTimeout = 5000 }
    $ms = New-Object System.IO.MemoryStream
    $buf = New-Object byte[] 4096
    $headerEnd = -1

    while ($headerEnd -lt 0) {
        $read = $stream.Read($buf, 0, $buf.Length)
        if ($read -le 0) { return $null }
        $ms.Write($buf, 0, $read)
        $arr = $ms.ToArray()
        for ($i = 0; $i -le ($arr.Length - 4); $i++) {
            if ($arr[$i] -eq 13 -and $arr[$i+1] -eq 10 -and $arr[$i+2] -eq 13 -and $arr[$i+3] -eq 10) {
                $headerEnd = $i
                break
            }
        }
        if ($arr.Length -gt 65536) { return $null }
    }

    $allBytes = $ms.ToArray()
    $headerStr = [System.Text.Encoding]::ASCII.GetString($allBytes, 0, $headerEnd)
    $lines = $headerStr -split "`r`n"
    if ($lines.Count -eq 0) { return $null }

    $parts = $lines[0].Split(" ")
    if ($parts.Count -lt 2) { return $null }
    $httpMethod = $parts[0].ToUpperInvariant()
    $rawTarget = $parts[1]

    $qIdx = $rawTarget.IndexOf("?")
    $absPath = if ($qIdx -ge 0) { $rawTarget.Substring(0, $qIdx) } else { $rawTarget }
    $queryStr = if ($qIdx -ge 0) { $rawTarget.Substring($qIdx + 1) } else { "" }

    $contentLength = 0
    for ($i = 1; $i -lt $lines.Count; $i++) {
        $colon = $lines[$i].IndexOf(":")
        if ($colon -gt 0) {
            $hk = $lines[$i].Substring(0, $colon).Trim().ToLowerInvariant()
            $hv = $lines[$i].Substring($colon + 1).Trim()
            if ($hk -eq "content-length") {
                [void][int]::TryParse($hv, [ref]$contentLength)
            }
        }
    }

    $bodyStart = $headerEnd + 4
    $bodyMs = New-Object System.IO.MemoryStream
    if ($allBytes.Length -gt $bodyStart) {
        $bodyMs.Write($allBytes, $bodyStart, $allBytes.Length - $bodyStart)
    }
    while ($bodyMs.Length -lt $contentLength) {
        $need = [Math]::Min($buf.Length, $contentLength - $bodyMs.Length)
        $r = $stream.Read($buf, 0, $need)
        if ($r -le 0) { break }
        $bodyMs.Write($buf, 0, $r)
    }

    $bodyText = if ($bodyMs.Length -gt 0) {
        [System.Text.Encoding]::UTF8.GetString($bodyMs.ToArray())
    } else {
        ""
    }

    return [PSCustomObject]@{
        HttpMethod  = $httpMethod
        Url         = [PSCustomObject]@{ AbsolutePath = $absPath }
        QueryString = (Parse-QueryString $queryStr)
        BodyText    = $bodyText
    }
}

# ============================================================================
# Request Router
# ============================================================================

function Handle-Request($ctx) {
    $req = $ctx.Request
    $res = $ctx.Response
    $method = $req.HttpMethod.ToUpperInvariant()
    $path = $req.Url.AbsolutePath

    try {
        if (-not $path.StartsWith("/api/")) {
            Serve-Static -response $res -urlPath $path
            return
        }

        # GET /api/health
        if ($method -eq "GET" -and $path -eq "/api/health") {
            Send-Json $res 200 ([ordered]@{
                ok         = $true
                runtime    = "powershell"
                mode       = $script:Config.mode
                configured = ((-not [string]::IsNullOrWhiteSpace($script:Config.accessId)) -and (-not [string]::IsNullOrWhiteSpace($script:Config.accessSecret)))
                region     = $script:Config.region
                timestamp  = (Get-UnixTimeMs)
            })
            return
        }

        # GET /api/config
        if ($method -eq "GET" -and $path -eq "/api/config") {
            Send-Json $res 200 ([ordered]@{
                ok     = $true
                config = (Get-PublicConfig $script:Config)
            })
            return
        }

        # POST /api/config
        if ($method -eq "POST" -and $path -eq "/api/config") {
            $body = Read-JsonBody $req
            if ($null -eq $body) {
                Send-Json $res 400 ([ordered]@{ ok = $false; error = "Missing JSON body" })
                return
            }
            if ($null -ne $body.mode -and $body.mode -in @("demo", "cloud", "sharing")) {
                $script:Config.mode = [string]$body.mode
            }
            if ($null -ne $body.region -and $RegionHosts.ContainsKey([string]$body.region)) {
                $script:Config.region = [string]$body.region
            }
            if ($null -ne $body.accessId) {
                $script:Config.accessId = ([string]$body.accessId).Trim()
            }
            if ($null -ne $body.accessSecret -and -not [string]::IsNullOrWhiteSpace([string]$body.accessSecret)) {
                $script:Config.accessSecret = ([string]$body.accessSecret).Trim()
            }
            if ($body.clearSecret -eq $true) {
                $script:Config.accessSecret = ""
            }
            if ($null -ne $body.uid) {
                $script:Config.uid = ([string]$body.uid).Trim()
            }
            if ($null -ne $body.pollIntervalMs) {
                $script:Config.pollIntervalMs = [int]$body.pollIntervalMs
            }

            $script:TokenCache.accessToken = $null
            $script:SpecCache = @{}
            Save-AppConfig $script:Config

            Send-Json $res 200 ([ordered]@{
                ok     = $true
                config = (Get-PublicConfig $script:Config)
            })
            return
        }

        # POST /api/test-connection
        if ($method -eq "POST" -and $path -eq "/api/test-connection") {
            $body = Read-JsonBody $req
            $testCfg = [ordered]@{
                region       = if ($body -and $body.region) { [string]$body.region } else { $script:Config.region }
                accessId     = if ($body -and $body.accessId) { ([string]$body.accessId).Trim() } else { $script:Config.accessId }
                accessSecret = if ($body -and $body.accessSecret -and -not [string]::IsNullOrWhiteSpace([string]$body.accessSecret)) { ([string]$body.accessSecret).Trim() } else { $script:Config.accessSecret }
                uid          = if ($body -and $null -ne $body.uid) { ([string]$body.uid).Trim() } else { $script:Config.uid }
            }
            $tok = Get-TuyaAccessToken $testCfg -ForceRefresh
            if (-not $tok.ok) {
                Send-Json $res 200 ([ordered]@{
                    ok        = $false
                    error     = $tok.error
                    latencyMs = $tok.latencyMs
                    regionUrl = $RegionHosts[$testCfg.region]
                })
                return
            }
            Send-Json $res 200 ([ordered]@{
                ok         = $true
                message    = "Successfully authenticated with Tuya IoT Cloud!"
                latencyMs  = $tok.latencyMs
                expireTime = $tok.expireTime
                regionUrl  = $RegionHosts[$testCfg.region]
            })
            return
        }

        # POST /api/tuya-qr/start (Home Assistant-style User Code + QR Login)
        if ($method -eq "POST" -and $path -eq "/api/tuya-qr/start") {
            $body = Read-JsonBody $req
            $userCode = if ($body -and $body.userCode) { [string]$body.userCode } else { "" }
            $clientId = if ($body -and $body.clientId) { [string]$body.clientId } else { $DefaultSharingClientId }
            $schema = if ($body -and $body.schema) { [string]$body.schema } else { $DefaultSharingSchema }
            $r = Start-TuyaQrLogin -userCode $userCode -clientId $clientId -schema $schema
            if (-not $r.ok) {
                Send-Json $res 200 ([ordered]@{ ok = $false; error = $r.error; tuyaCode = $r.tuyaCode; latencyMs = $r.latencyMs })
                return
            }
            $script:Config.sharingUserCode = $r.userCode
            $script:Config.sharingClientId = $clientId
            $script:Config.sharingSchema = $schema
            Save-AppConfig $script:Config
            Send-Json $res 200 ([ordered]@{
                ok           = $true
                qrToken      = $r.qrToken
                qrPayload    = $r.qrPayload
                userCode     = $r.userCode
                expiresInSec = $r.expiresInSec
                latencyMs    = $r.latencyMs
            })
            return
        }

        # POST /api/tuya-qr/poll
        if ($method -eq "POST" -and $path -eq "/api/tuya-qr/poll") {
            $body = Read-JsonBody $req
            $qrToken = if ($body -and $body.qrToken) { [string]$body.qrToken } else { "" }
            $userCode = if ($body -and $body.userCode) { [string]$body.userCode } else { $script:Config.sharingUserCode }
            $clientId = if ($body -and $body.clientId) { [string]$body.clientId } else { $script:Config.sharingClientId }
            if ([string]::IsNullOrWhiteSpace($qrToken) -or [string]::IsNullOrWhiteSpace($userCode)) {
                Send-Json $res 400 ([ordered]@{ ok = $false; status = "error"; error = "qrToken and userCode are required." })
                return
            }
            $r = Poll-TuyaQrLogin -qrToken $qrToken -userCode $userCode -clientId $clientId
            if ($r.ok -and $r.status -eq "confirmed") {
                $script:Config.mode = "sharing"
                $script:Config.sharingUserCode = $userCode.Trim()
                $script:Config.sharingClientId = $clientId
                $script:Config.sharingEndpoint = $r.endpoint
                $script:Config.sharingTerminalId = $r.terminalId
                $script:Config.sharingUid = $r.uid
                $script:Config.sharingUsername = $r.username
                $script:Config.sharingAccessToken = $r.accessToken
                $script:Config.sharingRefreshToken = $r.refreshToken
                $script:Config.sharingExpiresAt = $r.serverT + ($r.expireTime * 1000)
                $script:SpecCache = @{}
                Save-AppConfig $script:Config
                Send-Json $res 200 ([ordered]@{
                    ok      = $true
                    status  = "confirmed"
                    config  = (Get-PublicConfig $script:Config)
                    account = [ordered]@{
                        username = $r.username
                        uid      = $r.uid
                        endpoint = $r.endpoint
                    }
                })
                return
            }
            Send-Json $res 200 ([ordered]@{
                ok       = $r.ok
                status   = $r.status
                message  = $r.message
                tuyaCode = $r.tuyaCode
                error    = $r.error
            })
            return
        }

        # POST /api/tuya-qr/logout
        if ($method -eq "POST" -and $path -eq "/api/tuya-qr/logout") {
            $script:Config.sharingAccessToken = ""
            $script:Config.sharingRefreshToken = ""
            $script:Config.sharingSecret = ""
            $script:Config.sharingEndpoint = ""
            $script:Config.sharingTerminalId = ""
            $script:Config.sharingUid = ""
            $script:Config.sharingUsername = ""
            $script:Config.sharingExpiresAt = [int64]0
            if ($script:Config.mode -eq "sharing") { $script:Config.mode = "demo" }
            $script:SpecCache = @{}
            Save-AppConfig $script:Config
            Send-Json $res 200 ([ordered]@{ ok = $true; config = (Get-PublicConfig $script:Config) })
            return
        }

        # GET /api/homes
        if ($method -eq "GET" -and $path -eq "/api/homes") {
            if ($script:Config.mode -eq "demo") {
                Send-Json $res 200 ([ordered]@{ ok = $true; mode = "demo"; homes = @($script:DemoState.homes) })
                return
            }
            if ($script:Config.mode -eq "sharing") {
                $r = Get-SharingHomes $script:Config
                if (-not $r.ok) {
                    Send-Json $res 502 ([ordered]@{ ok = $false; mode = "sharing"; error = $r.error })
                    return
                }
                Send-Json $res 200 ([ordered]@{ ok = $true; mode = "sharing"; homes = @($r.homes) })
                return
            }
            $r = Get-CloudHomes $script:Config
            Send-Json $res 200 ([ordered]@{ ok = $true; mode = "cloud"; homes = @($r.homes) })
            return
        }

        # GET /api/devices
        if ($method -eq "GET" -and $path -eq "/api/devices") {
            $homeId = $req.QueryString["homeId"]
            if ($script:Config.mode -eq "demo") {
                $all = @($script:DemoState.devices.Values)
                $filtered = if (-not [string]::IsNullOrWhiteSpace($homeId) -and $homeId -ne "all") {
                    @($all | Where-Object { $_.homeId -eq $homeId })
                } else {
                    $all
                }
                Send-Json $res 200 ([ordered]@{ ok = $true; mode = "demo"; devices = @($filtered) })
                return
            }
            if ($script:Config.mode -eq "sharing") {
                $r = Get-SharingDevices -cfg $script:Config -homeId ([string]$homeId)
                if (-not $r.ok) {
                    Send-Json $res 502 ([ordered]@{ ok = $false; mode = "sharing"; error = $r.error })
                    return
                }
                Send-Json $res 200 ([ordered]@{ ok = $true; mode = "sharing"; devices = @($r.devices) })
                return
            }
            $r = Get-CloudDevices -cfg $script:Config -homeId ([string]$homeId)
            if (-not $r.ok) {
                Send-Json $res 502 ([ordered]@{ ok = $false; mode = "cloud"; error = $r.error })
                return
            }
            Send-Json $res 200 ([ordered]@{ ok = $true; mode = "cloud"; devices = @($r.devices) })
            return
        }

        # POST /api/devices/{id}/commands
        if ($method -eq "POST" -and $path -match "^/api/devices/([^/]+)/commands$") {
            $devId = [System.Uri]::UnescapeDataString($Matches[1])
            $body = Read-JsonBody $req
            if ($null -eq $body -or $null -eq $body.commands) {
                Send-Json $res 400 ([ordered]@{ ok = $false; error = "Body must contain 'commands' array" })
                return
            }
            $cmds = @($body.commands)

            if ($script:Config.mode -eq "demo") {
                if (-not $script:DemoState.devices.Contains($devId)) {
                    Send-Json $res 404 ([ordered]@{ ok = $false; error = "Demo device not found: $devId" })
                    return
                }
                $dev = $script:DemoState.devices[$devId]
                if (-not $dev.online) {
                    Send-Json $res 409 ([ordered]@{ ok = $false; error = "$($dev.name) is currently offline." })
                    return
                }
                Apply-DemoCommands -device $dev -commands $cmds
                Send-Json $res 200 ([ordered]@{
                    ok        = $true
                    mode      = "demo"
                    latencyMs = 24
                    device    = $dev
                })
                return
            }

            if ($script:Config.mode -eq "sharing") {
                $shRes = Invoke-SharingApi -Method "POST" -Path "/v1.1/m/thing/$devId/commands" -BodyObj ([ordered]@{ commands = $cmds }) -Cfg $script:Config
                if (-not $shRes.ok) {
                    Send-Json $res 502 ([ordered]@{ ok = $false; mode = "sharing"; error = $shRes.error; latencyMs = $shRes.latencyMs })
                    return
                }
                Send-Json $res 200 ([ordered]@{
                    ok        = $true
                    mode      = "sharing"
                    latencyMs = $shRes.latencyMs
                    result    = $shRes.result
                })
                return
            }

            $apiRes = Invoke-TuyaApi -Method "POST" -PathAndQuery "/v1.0/iot-03/devices/$devId/commands" -BodyObj @{ commands = $cmds } -Cfg $script:Config
            if (-not $apiRes.ok) {
                # Fallback to legacy v1.0 endpoint
                $fallback = Invoke-TuyaApi -Method "POST" -PathAndQuery "/v1.0/devices/$devId/commands" -BodyObj @{ commands = $cmds } -Cfg $script:Config
                if (-not $fallback.ok) {
                    Send-Json $res 502 ([ordered]@{ ok = $false; mode = "cloud"; error = $apiRes.error; latencyMs = $apiRes.latencyMs })
                    return
                }
                $apiRes = $fallback
            }
            Send-Json $res 200 ([ordered]@{
                ok        = $true
                mode      = "cloud"
                latencyMs = $apiRes.latencyMs
                result    = $apiRes.result
            })
            return
        }

        # GET /api/devices/{id}
        if ($method -eq "GET" -and $path -match "^/api/devices/([^/]+)$") {
            $devId = [System.Uri]::UnescapeDataString($Matches[1])
            if ($script:Config.mode -eq "demo") {
                if (-not $script:DemoState.devices.Contains($devId)) {
                    Send-Json $res 404 ([ordered]@{ ok = $false; error = "Device not found" })
                    return
                }
                Send-Json $res 200 ([ordered]@{ ok = $true; mode = "demo"; device = $script:DemoState.devices[$devId] })
                return
            }
            if ($script:Config.mode -eq "sharing") {
                $detailRes = Invoke-SharingApi -Method "GET" -Path "/v1.0/m/life/ha/devices/detail" -ParamsObj ([ordered]@{ devIds = $devId }) -Cfg $script:Config
                if (-not $detailRes.ok -or $null -eq $detailRes.result) {
                    Send-Json $res 502 ([ordered]@{ ok = $false; mode = "sharing"; error = if ($detailRes.error) { $detailRes.error } else { "Device detail unavailable" } })
                    return
                }
                $rawDev = @($detailRes.result) | Select-Object -First 1
                $spec = Get-SharingDeviceSpec -deviceId $devId -cfg $script:Config
                $dev = Build-NormalizedCloudDevice -rawDev $rawDev -spec $spec -statusList $rawDev.status
                Send-Json $res 200 ([ordered]@{ ok = $true; mode = "sharing"; device = $dev })
                return
            }
            $infoRes = Invoke-TuyaApi -Method "GET" -PathAndQuery "/v1.0/devices/$devId" -Cfg $script:Config
            if (-not $infoRes.ok) {
                Send-Json $res 502 ([ordered]@{ ok = $false; error = $infoRes.error })
                return
            }
            $spec = Get-CloudDeviceSpec -deviceId $devId -cfg $script:Config
            $stRes = Invoke-TuyaApi -Method "GET" -PathAndQuery "/v1.0/iot-03/devices/$devId/status" -Cfg $script:Config
            $stList = if ($stRes.ok) { $stRes.result } else { $infoRes.result.status }
            $dev = Build-NormalizedCloudDevice -rawDev $infoRes.result -spec $spec -statusList $stList
            Send-Json $res 200 ([ordered]@{ ok = $true; mode = "cloud"; device = $dev })
            return
        }

        # GET /api/scenes
        if ($method -eq "GET" -and $path -eq "/api/scenes") {
            Send-Json $res 200 ([ordered]@{ ok = $true; scenes = @($script:Scenes) })
            return
        }

        # POST /api/scenes
        if ($method -eq "POST" -and $path -eq "/api/scenes") {
            $body = Read-JsonBody $req
            if ($null -eq $body -or [string]::IsNullOrWhiteSpace([string]$body.name)) {
                Send-Json $res 400 ([ordered]@{ ok = $false; error = "Scene name is required" })
                return
            }
            $scene = [ordered]@{
                id          = "scene_" + ([Guid]::NewGuid().ToString("N").Substring(0, 8))
                name        = ([string]$body.name).Trim()
                icon        = if ($body.icon) { [string]$body.icon } else { "sparkles" }
                description = if ($body.description) { [string]$body.description } else { "Custom smart scene" }
                actions     = @($body.actions)
            }
            $script:Scenes = @($script:Scenes) + @($scene)
            Save-Scenes $script:Scenes
            Send-Json $res 201 ([ordered]@{ ok = $true; scene = $scene; scenes = @($script:Scenes) })
            return
        }

        # DELETE /api/scenes/{id}
        if ($method -eq "DELETE" -and $path -match "^/api/scenes/([^/]+)$") {
            $sceneId = [System.Uri]::UnescapeDataString($Matches[1])
            $script:Scenes = @($script:Scenes | Where-Object { $_.id -ne $sceneId })
            Save-Scenes $script:Scenes
            Send-Json $res 200 ([ordered]@{ ok = $true; scenes = @($script:Scenes) })
            return
        }

        # POST /api/scenes/{id}/run
        if ($method -eq "POST" -and $path -match "^/api/scenes/([^/]+)/run$") {
            $sceneId = [System.Uri]::UnescapeDataString($Matches[1])
            $scene = $script:Scenes | Where-Object { $_.id -eq $sceneId } | Select-Object -First 1
            if ($null -eq $scene) {
                Send-Json $res 404 ([ordered]@{ ok = $false; error = "Scene not found" })
                return
            }

            # Group actions by deviceId
            $grouped = [ordered]@{}
            foreach ($act in @($scene.actions)) {
                $dId = [string]$act.deviceId
                if (-not $grouped.Contains($dId)) { $grouped[$dId] = @() }
                $grouped[$dId] += [ordered]@{ code = [string]$act.code; value = $act.value }
            }

            $results = @()
            foreach ($dId in $grouped.Keys) {
                $cmds = @($grouped[$dId])
                if ($script:Config.mode -eq "demo") {
                    if ($script:DemoState.devices.Contains($dId)) {
                        $dev = $script:DemoState.devices[$dId]
                        if ($dev.online) {
                            Apply-DemoCommands -device $dev -commands $cmds
                            $results += [ordered]@{ deviceId = $dId; ok = $true }
                        } else {
                            $results += [ordered]@{ deviceId = $dId; ok = $false; error = "Offline" }
                        }
                    } else {
                        $results += [ordered]@{ deviceId = $dId; ok = $false; error = "Not found" }
                    }
                } elseif ($script:Config.mode -eq "sharing") {
                    $shRes = Invoke-SharingApi -Method "POST" -Path "/v1.1/m/thing/$dId/commands" -BodyObj ([ordered]@{ commands = $cmds }) -Cfg $script:Config
                    $results += [ordered]@{ deviceId = $dId; ok = $shRes.ok; error = $shRes.error }
                } else {
                    $apiRes = Invoke-TuyaApi -Method "POST" -PathAndQuery "/v1.0/iot-03/devices/$dId/commands" -BodyObj @{ commands = $cmds } -Cfg $script:Config
                    $results += [ordered]@{ deviceId = $dId; ok = $apiRes.ok; error = $apiRes.error }
                }
            }

            Send-Json $res 200 ([ordered]@{ ok = $true; scene = $scene.name; results = @($results) })
            return
        }

        # POST /api/demo/reset
        if ($method -eq "POST" -and $path -eq "/api/demo/reset") {
            $script:DemoState = New-DemoState
            Send-Json $res 200 ([ordered]@{ ok = $true; message = "Demo devices reset to defaults" })
            return
        }

        # POST /api/demo/toggle-online/{id}
        if ($method -eq "POST" -and $path -match "^/api/demo/toggle-online/([^/]+)$") {
            $devId = [System.Uri]::UnescapeDataString($Matches[1])
            if ($script:DemoState.devices.Contains($devId)) {
                $dev = $script:DemoState.devices[$devId]
                $dev.online = -not [bool]$dev.online
                Send-Json $res 200 ([ordered]@{ ok = $true; device = $dev })
                return
            }
            Send-Json $res 404 ([ordered]@{ ok = $false; error = "Demo device not found" })
            return
        }

        Send-Json $res 404 ([ordered]@{ ok = $false; error = "API endpoint not found: $method $path" })
    } catch {
        try {
            Send-Json $res 500 ([ordered]@{ ok = $false; error = $_.Exception.Message })
        } catch {}
    }
}

# ============================================================================
# Start Local TCP HTTP Listener (IPv4 127.0.0.1 + IPv6 ::1 for fast localhost)
# ============================================================================

if ($NoStart) { return }

$listeners = @()
$v4 = New-Object System.Net.Sockets.TcpListener -ArgumentList ([System.Net.IPAddress]::Loopback), $Port
try {
    $v4.Start()
    $listeners += $v4
} catch {
    Write-Host "ERROR: Could not bind to port $Port. Is another process using it?" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
}

try {
    $v6 = New-Object System.Net.Sockets.TcpListener -ArgumentList ([System.Net.IPAddress]::IPv6Loopback), $Port
    $v6.Start()
    $listeners += $v6
} catch {
    # IPv6 optional; IPv4 loopback is already active
}

Write-Host ""
Write-Host "  Tuya Smart Home Web Server (PowerShell)" -ForegroundColor Cyan
Write-Host "  URL  : http://localhost:$Port" -ForegroundColor Green
Write-Host "  Mode : $($script:Config.mode.ToUpper())" -ForegroundColor Yellow
Write-Host "  Press Ctrl+C to stop." -ForegroundColor DarkGray
Write-Host ""

try {
    while ($true) {
        $handled = $false
        foreach ($lst in $listeners) {
            if ($lst.Pending()) {
                $handled = $true
                $client = $lst.AcceptTcpClient()
                try {
                    $stream = $client.GetStream()
                    $req = Read-HttpRequest $stream
                    if ($null -ne $req) {
                        $ctx = [PSCustomObject]@{
                            Request  = $req
                            Response = [PSCustomObject]@{ Stream = $stream }
                        }
                        Handle-Request $ctx
                    }
                } catch {
                    # Ignore abrupt browser socket disconnects
                } finally {
                    $client.Close()
                }
            }
        }
        if (-not $handled) {
            Start-Sleep -Milliseconds 12
        }
    }
} finally {
    foreach ($lst in $listeners) {
        try { $lst.Stop() } catch {}
    }
    $HttpClient.Dispose()
    Write-Host "Server stopped." -ForegroundColor DarkGray
}
