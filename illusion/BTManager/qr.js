/**
 * Minimal QR Code generator (Model 2, ECC Level L, Byte mode, Versions 1-6).
 * ES5 compatible - WebKit 533 (Kindle Mesquite). Zero dependencies.
 *
 * Exposes window.KindleQR = { encode: fn(text), render: fn(el, text, pixelSize) }
 */
(function(root) {
    "use strict";

    // GF(256) with primitive polynomial 0x11D
    var GF_EXP = [];
    var GF_LOG = [];
    (function initGF() {
        var x = 1;
        var i;
        for (i = 0; i < 255; i++) {
            GF_EXP[i] = x;
            GF_LOG[x] = i;
            x = x << 1;
            if (x & 0x100) x ^= 0x11d;
        }
        for (i = 255; i < 512; i++) {
            GF_EXP[i] = GF_EXP[i - 255];
        }
    })();

    function gfMul(a, b) {
        if (a === 0 || b === 0) return 0;
        return GF_EXP[GF_LOG[a] + GF_LOG[b]];
    }

    function rsGenerator(degree) {
        var poly = [1];
        var i, j, next;
        for (i = 0; i < degree; i++) {
            next = [];
            for (j = 0; j < poly.length + 1; j++) next[j] = 0;
            for (j = 0; j < poly.length; j++) {
                next[j] ^= poly[j];
                next[j + 1] ^= gfMul(poly[j], GF_EXP[i]);
            }
            poly = next;
        }
        return poly;
    }

    function rsEncode(data, ecCount) {
        var gen = rsGenerator(ecCount);
        var res = [];
        var i, j, factor;
        for (i = 0; i < ecCount; i++) res[i] = 0;
        for (i = 0; i < data.length; i++) {
            factor = data[i] ^ res[0];
            for (j = 0; j < ecCount - 1; j++) {
                res[j] = res[j + 1] ^ gfMul(gen[j + 1], factor);
            }
            res[ecCount - 1] = gfMul(gen[ecCount], factor);
        }
        return res;
    }

    // ECC Level L parameters for Versions 1..6 (up to 134 bytes in byte mode)
    var VERSIONS = [
        null,
        { v: 1, size: 21, dataBytes: 19,  ecPerBlock: 7,  blocks: 1, align: [] },
        { v: 2, size: 25, dataBytes: 34,  ecPerBlock: 10, blocks: 1, align: [6, 18] },
        { v: 3, size: 29, dataBytes: 55,  ecPerBlock: 15, blocks: 1, align: [6, 22] },
        { v: 4, size: 33, dataBytes: 80,  ecPerBlock: 20, blocks: 1, align: [6, 26] },
        { v: 5, size: 37, dataBytes: 108, ecPerBlock: 26, blocks: 1, align: [6, 30] },
        { v: 6, size: 41, dataBytes: 136, ecPerBlock: 18, blocks: 2, align: [6, 34] }
    ];

    function utf8Bytes(str) {
        var out = [];
        var i, c;
        for (i = 0; i < str.length; i++) {
            c = str.charCodeAt(i);
            if (c < 0x80) {
                out.push(c);
            } else if (c < 0x800) {
                out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
            } else {
                out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
            }
        }
        return out;
    }

    function pickVersion(byteLen) {
        var v;
        for (v = 1; v < VERSIONS.length; v++) {
            // Byte mode overhead: 4-bit mode + 8-bit length = 12 bits -> 2 bytes
            if (byteLen <= VERSIONS[v].dataBytes - 2) return VERSIONS[v];
        }
        return null;
    }

    function buildCodewords(bytes, spec) {
        var bits = [];
        function pushBits(val, count) {
            for (var i = count - 1; i >= 0; i--) {
                bits.push((val >> i) & 1);
            }
        }

        // Byte mode (0100) + 8-bit char count
        pushBits(4, 4);
        pushBits(bytes.length, 8);
        var i;
        for (i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);

        var totalBits = spec.dataBytes * 8;
        var term = Math.min(4, totalBits - bits.length);
        pushBits(0, term);
        while (bits.length % 8 !== 0) bits.push(0);

        var data = [];
        for (i = 0; i < bits.length; i += 8) {
            var b = 0;
            for (var j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
            data.push(b);
        }
        var pad = [0xec, 0x11];
        var p = 0;
        while (data.length < spec.dataBytes) {
            data.push(pad[p]);
            p ^= 1;
        }

        // Split into RS blocks (all supported versions have equal-sized blocks)
        var blockLen = spec.dataBytes / spec.blocks;
        var dataBlocks = [];
        var ecBlocks = [];
        for (i = 0; i < spec.blocks; i++) {
            var slice = data.slice(i * blockLen, (i + 1) * blockLen);
            dataBlocks.push(slice);
            ecBlocks.push(rsEncode(slice, spec.ecPerBlock));
        }

        var codewords = [];
        var col;
        for (col = 0; col < blockLen; col++) {
            for (i = 0; i < spec.blocks; i++) codewords.push(dataBlocks[i][col]);
        }
        for (col = 0; col < spec.ecPerBlock; col++) {
            for (i = 0; i < spec.blocks; i++) codewords.push(ecBlocks[i][col]);
        }
        return codewords;
    }

    function makeGrid(size, fill) {
        var g = [];
        var r, c;
        for (r = 0; r < size; r++) {
            var row = [];
            for (c = 0; c < size; c++) row.push(fill);
            g.push(row);
        }
        return g;
    }

    function setFunctionPatterns(grid, res, spec) {
        var size = spec.size;

        function setMod(r, c, dark) {
            if (r >= 0 && r < size && c >= 0 && c < size) {
                grid[r][c] = dark ? 1 : 0;
                res[r][c] = 1;
            }
        }

        function drawFinder(top, left) {
            var r, c, dark;
            for (r = -1; r <= 7; r++) {
                for (c = -1; c <= 7; c++) {
                    if (r < 0 || r > 6 || c < 0 || c > 6) {
                        dark = false;
                    } else if (r === 0 || r === 6 || c === 0 || c === 6) {
                        dark = true;
                    } else if (r >= 2 && r <= 4 && c >= 2 && c <= 4) {
                        dark = true;
                    } else {
                        dark = false;
                    }
                    setMod(top + r, left + c, dark);
                }
            }
        }

        drawFinder(0, 0);
        drawFinder(0, size - 7);
        drawFinder(size - 7, 0);

        // Timing patterns
        var i;
        for (i = 8; i < size - 8; i++) {
            setMod(6, i, i % 2 === 0);
            setMod(i, 6, i % 2 === 0);
        }

        // Alignment patterns
        var a = spec.align;
        var ai, aj, dr, dc, cr, cc;
        for (ai = 0; ai < a.length; ai++) {
            for (aj = 0; aj < a.length; aj++) {
                cr = a[ai];
                cc = a[aj];
                if (res[cr][cc]) continue;
                for (dr = -2; dr <= 2; dr++) {
                    for (dc = -2; dc <= 2; dc++) {
                        setMod(cr + dr, cc + dc,
                            Math.max(Math.abs(dr), Math.abs(dc)) === 2 || (dr === 0 && dc === 0));
                    }
                }
            }
        }

        // Dark module
        setMod(4 * spec.v + 9, 8, true);

        // Reserve format info areas (filled after masking)
        for (i = 0; i <= 8; i++) {
            if (i !== 6) {
                res[8][i] = 1;
                res[i][8] = 1;
            }
        }
        for (i = 0; i < 8; i++) {
            res[8][size - 1 - i] = 1;
        }
        for (i = 0; i < 7; i++) {
            res[size - 1 - i][8] = 1;
        }
    }

    function placeDataBits(grid, res, codewords) {
        var size = grid.length;
        var bitIdx = 0;
        var totalBits = codewords.length * 8;
        var up = true;
        var col, row, offset, c, bit;

        for (col = size - 1; col >= 1; col -= 2) {
            if (col === 6) col = 5;
            for (offset = 0; offset < size; offset++) {
                row = up ? (size - 1 - offset) : offset;
                for (c = 0; c < 2; c++) {
                    var cc = col - c;
                    if (res[row][cc]) continue;
                    bit = 0;
                    if (bitIdx < totalBits) {
                        bit = (codewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
                        bitIdx++;
                    }
                    grid[row][cc] = bit;
                }
            }
            up = !up;
        }
    }

    function maskBit(mask, r, c) {
        switch (mask) {
            case 0: return ((r + c) % 2) === 0;
            case 1: return (r % 2) === 0;
            case 2: return (c % 3) === 0;
            case 3: return ((r + c) % 3) === 0;
            case 4: return ((Math.floor(r / 2) + Math.floor(c / 3)) % 2) === 0;
            case 5: return (((r * c) % 2) + ((r * c) % 3)) === 0;
            case 6: return ((((r * c) % 2) + ((r * c) % 3)) % 2) === 0;
            case 7: return ((((r + c) % 2) + ((r * c) % 3)) % 2) === 0;
        }
        return false;
    }

    function formatBitsForMask(mask) {
        // ECC Level L = 01
        var data = (1 << 3) | mask;
        var rem = data << 10;
        var i;
        for (i = 14; i >= 10; i--) {
            if ((rem >> i) & 1) rem ^= (0x537 << (i - 10));
        }
        return ((data << 10) | rem) ^ 0x5412;
    }

    function writeFormatInfo(grid, mask) {
        var size = grid.length;
        var bits = formatBitsForMask(mask);
        var i, b;
        // Copy 1: top-left
        var coords1 = [
            [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
            [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]
        ];
        // Copy 2: bottom-left & top-right
        var coords2 = [
            [size - 1, 8], [size - 2, 8], [size - 3, 8], [size - 4, 8],
            [size - 5, 8], [size - 6, 8], [size - 7, 8],
            [8, size - 8], [8, size - 7], [8, size - 6], [8, size - 5],
            [8, size - 4], [8, size - 3], [8, size - 2], [8, size - 1]
        ];
        for (i = 0; i < 15; i++) {
            b = (bits >> (14 - i)) & 1;
            grid[coords1[i][0]][coords1[i][1]] = b;
            grid[coords2[i][0]][coords2[i][1]] = b;
        }
    }

    function cloneAndMask(base, res, mask) {
        var size = base.length;
        var out = [];
        var r, c, row;
        for (r = 0; r < size; r++) {
            row = [];
            for (c = 0; c < size; c++) {
                row.push(res[r][c] ? base[r][c] : (base[r][c] ^ (maskBit(mask, r, c) ? 1 : 0)));
            }
            out.push(row);
        }
        writeFormatInfo(out, mask);
        return out;
    }

    function penaltyScore(grid) {
        var size = grid.length;
        var score = 0;
        var r, c, run, dark = 0;

        // Rule 1: runs of 5+
        for (r = 0; r < size; r++) {
            run = 1;
            for (c = 1; c < size; c++) {
                if (grid[r][c] === grid[r][c - 1]) {
                    run++;
                    if (run === 5) score += 3;
                    else if (run > 5) score += 1;
                } else {
                    run = 1;
                }
            }
        }
        for (c = 0; c < size; c++) {
            run = 1;
            for (r = 1; r < size; r++) {
                if (grid[r][c] === grid[r - 1][c]) {
                    run++;
                    if (run === 5) score += 3;
                    else if (run > 5) score += 1;
                } else {
                    run = 1;
                }
            }
        }

        // Rule 2: 2x2 blocks + Rule 4 count
        for (r = 0; r < size; r++) {
            for (c = 0; c < size; c++) {
                if (grid[r][c]) dark++;
                if (r < size - 1 && c < size - 1) {
                    var v = grid[r][c];
                    if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) {
                        score += 3;
                    }
                }
            }
        }

        // Rule 4: dark ratio balance
        var pct = (dark * 100) / (size * size);
        score += Math.floor(Math.abs(pct - 50) / 5) * 10;
        return score;
    }

    function encode(text) {
        var bytes = utf8Bytes(String(text || ""));
        var spec = pickVersion(bytes.length);
        if (!spec) return null;

        var codewords = buildCodewords(bytes, spec);
        var base = makeGrid(spec.size, 0);
        var res = makeGrid(spec.size, 0);
        setFunctionPatterns(base, res, spec);
        placeDataBits(base, res, codewords);

        var best = null;
        var bestScore = 1e9;
        var m, candidate, s;
        for (m = 0; m < 8; m++) {
            candidate = cloneAndMask(base, res, m);
            s = penaltyScore(candidate);
            if (s < bestScore) {
                bestScore = s;
                best = candidate;
            }
        }
        return best;
    }

    function render(container, text, targetPx) {
        if (!container) return false;
        var grid = encode(text);
        if (!grid) return false;

        var quiet = 4;
        var modules = grid.length + quiet * 2;
        var scale = Math.max(2, Math.floor((targetPx || 320) / modules));
        var px = modules * scale;

        container.innerHTML = "";
        var canvas = document.createElement("canvas");
        if (canvas && canvas.getContext) {
            canvas.width = px;
            canvas.height = px;
            canvas.style.width = px + "px";
            canvas.style.height = px + "px";
            var ctx = canvas.getContext("2d");
            ctx.fillStyle = "#ffffff";
            ctx.fillRect(0, 0, px, px);
            ctx.fillStyle = "#000000";
            for (var r = 0; r < grid.length; r++) {
                for (var c = 0; c < grid.length; c++) {
                    if (grid[r][c]) {
                        ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
                    }
                }
            }
            container.appendChild(canvas);
            return true;
        }

        // Table fallback if canvas is unavailable
        var html = '<table class="qr-table" cellspacing="0" cellpadding="0" style="border-collapse:collapse;margin:0 auto;border:' + (quiet * scale) + 'px solid #fff;">';
        for (var tr = 0; tr < grid.length; tr++) {
            html += "<tr>";
            for (var tc = 0; tc < grid.length; tc++) {
                html += '<td style="width:' + scale + 'px;height:' + scale + 'px;background:' + (grid[tr][tc] ? "#000" : "#fff") + ';"></td>';
            }
            html += "</tr>";
        }
        html += "</table>";
        container.innerHTML = html;
        return true;
    }

    var api = { encode: encode, render: render };
    if (typeof module !== "undefined" && module.exports) {
        module.exports = api;
    } else {
        root.KindleQR = api;
    }
})(typeof window !== "undefined" ? window : this);
