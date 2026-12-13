/**
 * Self-contained ISO/IEC 18004 QR Code SVG Generator (Byte mode, ECC Level M, Versions 1-10)
 * Runs 100% locally in the browser so Tuya QR login tokens are never sent to external image APIs.
 */
(function (global) {
  "use strict";

  // Version specs for ECC Level M: [totalDataBytes, eccPerBlock, [[count, dataPerBlock], ...]]
  const VERSION_SPECS = [
    null,
    [16, 10, [[1, 16]]],
    [28, 16, [[1, 28]]],
    [44, 26, [[1, 44]]],
    [64, 18, [[2, 32]]],
    [86, 24, [[2, 43]]],
    [108, 16, [[4, 27]]],
    [124, 18, [[4, 31]]],
    [154, 22, [[2, 38], [2, 39]]],
    [182, 22, [[3, 36], [2, 37]]],
    [216, 26, [[4, 43], [1, 44]]],
  ];

  const ALIGN_POS = [
    null,
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
  ];

  const VERSION_INFO = {
    7: 0x07c94,
    8: 0x085bc,
    9: 0x09a99,
    10: 0x0a4d3,
  };

  // Precomputed 15-bit format strings for ECC Level M (00) + mask 0..7
  const FORMAT_BITS_M = [
    0x5412, 0x5125, 0x5e7c, 0x5b4b, 0x45f9, 0x40ce, 0x4f97, 0x4aa0,
  ];

  // GF(256) log/exp tables with primitive polynomial 0x11d
  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  (function initGf() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return EXP[LOG[a] + LOG[b]];
  }

  function rsGeneratorPoly(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const factor = EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsRemainder(data, eccLen) {
    const gen = rsGeneratorPoly(eccLen);
    const rem = new Uint8Array(eccLen);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ rem[0];
      for (let j = 0; j < eccLen - 1; j++) rem[j] = rem[j + 1];
      rem[eccLen - 1] = 0;
      if (factor !== 0) {
        for (let j = 0; j < eccLen; j++) rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
    return rem;
  }

  function utf8Bytes(str) {
    return Array.from(new TextEncoder().encode(str));
  }

  function pickVersion(byteLen) {
    for (let v = 1; v <= 10; v++) {
      const totalDataBits = VERSION_SPECS[v][0] * 8;
      const countBits = v <= 9 ? 8 : 16;
      const neededBits = 4 + countBits + byteLen * 8;
      if (neededBits <= totalDataBits) return v;
    }
    throw new Error("QR payload too long (max 213 bytes)");
  }

  function buildCodewords(bytes, version) {
    const [totalDataBytes, eccLen, groups] = VERSION_SPECS[version];
    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };

    // Byte mode indicator (0100)
    pushBits(0b0100, 4);
    pushBits(bytes.length, version <= 9 ? 8 : 16);
    for (const b of bytes) pushBits(b, 8);

    // Terminator (up to 4 zero bits)
    const capBits = totalDataBytes * 8;
    const term = Math.min(4, capBits - bits.length);
    for (let i = 0; i < term; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);

    const dataBytes = [];
    for (let i = 0; i < bits.length; i += 8) {
      let val = 0;
      for (let j = 0; j < 8; j++) val = (val << 1) | bits[i + j];
      dataBytes.push(val);
    }

    // Pad bytes 0xEC, 0x11
    let padToggle = true;
    while (dataBytes.length < totalDataBytes) {
      dataBytes.push(padToggle ? 0xec : 0x11);
      padToggle = !padToggle;
    }

    // Split into RS blocks & compute ECC
    const dataBlocks = [];
    const eccBlocks = [];
    let offset = 0;
    for (const [count, blockLen] of groups) {
      for (let i = 0; i < count; i++) {
        const blk = dataBytes.slice(offset, offset + blockLen);
        offset += blockLen;
        dataBlocks.push(blk);
        eccBlocks.push(rsRemainder(blk, eccLen));
      }
    }

    // Interleave data codewords, then ECC codewords
    const out = [];
    const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
    for (let i = 0; i < maxDataLen; i++) {
      for (const blk of dataBlocks) {
        if (i < blk.length) out.push(blk[i]);
      }
    }
    for (let i = 0; i < eccLen; i++) {
      for (const ecc of eccBlocks) out.push(ecc[i]);
    }
    return out;
  }

  function createMatrix(version) {
    const size = 17 + version * 4;
    const mat = Array.from({ length: size }, () => new Int8Array(size));
    const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

    const setMod = (r, c, dark) => {
      if (r < 0 || c < 0 || r >= size || c >= size) return;
      mat[r][c] = dark ? 1 : 0;
      isFunc[r][c] = 1;
    };

    // Finder patterns + separators
    const drawFinder = (tr, tc) => {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const r = tr + dr;
          const c = tc + dc;
          if (r < 0 || c < 0 || r >= size || c >= size) continue;
          const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
          const dark =
            inOuter &&
            (dr === 0 ||
              dr === 6 ||
              dc === 0 ||
              dc === 6 ||
              (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
          setMod(r, c, dark);
        }
      }
    };
    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Alignment patterns
    const centers = ALIGN_POS[version];
    for (const r of centers) {
      for (const c of centers) {
        if (isFunc[r][c]) continue;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
            setMod(r + dr, c + dc, dark);
          }
        }
      }
    }

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
      if (!isFunc[6][i]) setMod(6, i, i % 2 === 0);
      if (!isFunc[i][6]) setMod(i, 6, i % 2 === 0);
    }

    // Dark module + reserve format info areas
    setMod(size - 8, 8, true);
    for (let i = 0; i <= 8; i++) {
      if (i !== 6) {
        isFunc[8][i] = 1;
        isFunc[i][8] = 1;
      }
    }
    for (let i = size - 8; i < size; i++) {
      isFunc[8][i] = 1;
      isFunc[i][8] = 1;
    }

    // Version info for versions 7..10
    if (version >= 7) {
      const vBits = VERSION_INFO[version];
      for (let i = 0; i < 18; i++) {
        const bit = ((vBits >>> i) & 1) === 1;
        const a = Math.floor(i / 3);
        const b = size - 11 + (i % 3);
        setMod(a, b, bit);
        setMod(b, a, bit);
      }
    }

    return { size, mat, isFunc };
  }

  function placeData(mat, isFunc, codewords) {
    const size = mat.length;
    let bitIdx = 0;
    const totalBits = codewords.length * 8;
    let upward = true;

    for (let col = size - 1; col >= 1; col -= 2) {
      if (col === 6) col = 5;
      for (let step = 0; step < size; step++) {
        const r = upward ? size - 1 - step : step;
        for (let dx = 0; dx < 2; dx++) {
          const c = col - dx;
          if (isFunc[r][c]) continue;
          let dark = 0;
          if (bitIdx < totalBits) {
            dark = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
            bitIdx++;
          }
          mat[r][c] = dark;
        }
      }
      upward = !upward;
    }
  }

  function applyFormat(mat, maskIdx) {
    const size = mat.length;
    const bits = FORMAT_BITS_M[maskIdx];
    const bitAt = (i) => (bits >>> i) & 1;

    // Top-left around finder (bits 0..14)
    for (let i = 0; i <= 5; i++) mat[8][i] = bitAt(14 - i);
    mat[8][7] = bitAt(8);
    mat[8][8] = bitAt(7);
    mat[7][8] = bitAt(6);
    for (let i = 9; i < 15; i++) mat[14 - i][8] = bitAt(14 - i);

    // Bottom-left and top-right
    for (let i = 0; i < 8; i++) mat[8][size - 1 - i] = bitAt(i);
    for (let i = 0; i < 7; i++) mat[size - 1 - i][8] = bitAt(14 - i);
    mat[size - 8][8] = 1;
  }

  function maskFn(idx, r, c) {
    switch (idx) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
      case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
      default: return false;
    }
  }

  function scorePenalty(mat) {
    const n = mat.length;
    let score = 0;

    // Rule 1: runs of 5+ same color
    for (let r = 0; r < n; r++) {
      let run = 1;
      for (let c = 1; c < n; c++) {
        if (mat[r][c] === mat[r][c - 1]) run++;
        else { if (run >= 5) score += 3 + (run - 5); run = 1; }
      }
      if (run >= 5) score += 3 + (run - 5);
    }
    for (let c = 0; c < n; c++) {
      let run = 1;
      for (let r = 1; r < n; r++) {
        if (mat[r][c] === mat[r - 1][c]) run++;
        else { if (run >= 5) score += 3 + (run - 5); run = 1; }
      }
      if (run >= 5) score += 3 + (run - 5);
    }

    // Rule 2: 2x2 blocks
    for (let r = 0; r < n - 1; r++) {
      for (let c = 0; c < n - 1; c++) {
        const v = mat[r][c];
        if (v === mat[r][c + 1] && v === mat[r + 1][c] && v === mat[r + 1][c + 1]) score += 3;
      }
    }

    // Rule 4: dark ratio balance
    let darkCount = 0;
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) darkCount += mat[r][c];
    const pct = (darkCount * 100) / (n * n);
    score += Math.floor(Math.abs(pct - 50) / 5) * 10;
    return score;
  }

  function generateMatrix(text) {
    const bytes = utf8Bytes(text);
    const version = pickVersion(bytes.length);
    const codewords = buildCodewords(bytes, version);
    const { size, mat, isFunc } = createMatrix(version);
    placeData(mat, isFunc, codewords);

    let bestMat = null;
    let bestScore = Infinity;

    for (let m = 0; m < 8; m++) {
      const candidate = mat.map((row) => new Int8Array(row));
      for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
          if (!isFunc[r][c] && maskFn(m, r, c)) {
            candidate[r][c] ^= 1;
          }
        }
      }
      applyFormat(candidate, m);
      const penalty = scorePenalty(candidate);
      if (penalty < bestScore) {
        bestScore = penalty;
        bestMat = candidate;
      }
    }

    return { version, size, modules: bestMat };
  }

  function toSvg(text, pixelSize = 220) {
    const { size, modules } = generateMatrix(text);
    const quiet = 4;
    const total = size + quiet * 2;
    let d = "";
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (modules[r][c]) {
          d += `M${c + quiet},${r + quiet}h1v1h-1z`;
        }
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${pixelSize}" height="${pixelSize}" shape-rendering="crispEdges" role="img" aria-label="Tuya Login QR Code"><rect width="${total}" height="${total}" fill="#ffffff"/><path d="${d}" fill="#000000"/></svg>`;
  }

  global.TuyaQrCode = { generateMatrix, toSvg };
})(window);
