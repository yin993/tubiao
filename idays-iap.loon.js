/*
 * ============================================================================
 *  idays-iap.loon.js  —  iDays / Days Matter (2q10) 内购解锁 · Loon 脚本
 * ============================================================================
 *  用法：http-response 脚本，需要 requires-body = true, binary-body-mode = true
 *
 *  [Script]
 *  iDays-clhaze = http-response,pattern=^https:\/\/(icity-sync|clsync-dmtr)\.2q10\.com\/,requires-body = true,binary-body-mode = true,script-path=idays-iap.loon.js,tag=iDaysClhaze,timeout = 15,argument = "key="
 *  iDays-apple-iap = http-response,pattern=^https:\/\/(inappcheck|buy|sandbox|mzstorekit|purchase)\.itunes\.apple\.com\/|^https:\/\/(bag\.itunes\.apple\.com|amp-api-edge\.apps\.apple\.com)\/,requires-body = true,binary-body-mode = true,script-path=idays-iap.loon.js,tag=iDaysAppleIap,timeout = 15
 *
 *  两层逻辑：
 *   Layer A (clhaze)  : icity-sync / clsync-dmtr .2q10.com 的响应是
 *                      application/clhaze 加密信封（AES-CBC 族，密文全部
 *                      16 字节对齐，ETag = MD5(密文)）。脚本解密 → JSON →
 *                      应用 PRO_PATCHES 重写 Pro 字段 → 重加密 → 回写。
 *   Layer B (Apple IAP): inappcheck / buy / mzstorekit / bag / amp-api-edge
 *                      等 StoreKit 端点。默认全量记录（Loon 脚本日志 +
 *                      persistentStore 环形日志），可选 verifyReceipt 伪造
 *                      与 JSON 路径补丁重写。
 *
 *  密钥来源：CFG.CLHAZE_KEY_HEX 或 argument 里的 key=<hex>。
 *  密钥未知时 clhaze 层自动透传并在日志提示，Apple 层照常记录。
 *
 *  纯 ES5 + 纯 JS 实现（AES/MD5/Base64/UTF-8 全部内置，运行时自检）。
 * ============================================================================
 */

// ============================================================================
// 配置区
// ============================================================================
var CFG = {
    // ---------- clhaze 层 ----------
    // AES 密钥 hex：32 位 = AES-128，48 = 192，64 = 256。
    // 也可在 [Script] 行 argument 里传：argument = "key=00112233..."
    CLHAZE_KEY_HEX: "",

    // IV 方案（由配套工具 clhaze_key_hunt.ps1 确定）：
    //   "prepend" = 密文前 16 字节是随机 IV（默认猜测）
    //   "zero"    = 全零 IV
    CLHAZE_IV_MODE: "prepend",

    // ETag 处理：
    //   "keep" = 保留原 ETag（客户端 If-None-Match 仍命中服务器 → 304 流程最优）
    //   "md5"  = 重算 W/"md5(新密文)"（内部自洽，但每次启动都 200 全量）
    ETAG_MODE: "keep",

    // Pro 字段重写：点路径 + 值。例：
    //   { path: "user.is_pro",      value: true }
    //   { path: "user.pro_expire",  value: 9999999999 }
    // 先用 PRO_SCAN 找出真实字段名再填。
    PRO_PATCHES: [],

    // 扫描模式：解密成功后，把所有键名像 Pro/VIP 的叶子路径打进日志
    PRO_SCAN: true,

    // ---------- Apple IAP 层 ----------
    APPLE_LOG: true,        // 记录 Apple IAP 端点的请求/响应
    APPLE_MAX_DUMP: 4096,   // persistentStore 环形日志里每条 body 最多存多少字节
    APPLE_NOTIFY: false,    // 捕获到新 Apple IAP 响应时发系统通知
    FORCE_RECEIPT: false,   // /verifyReceipt → 返回 RECEIPT_TEMPLATE 伪造回执
    RECEIPT_TEMPLATE: null, // 对象或 JSON 字符串；null = 内置最小模板
    APPLE_PATCHES: [],      // 通用 JSON 补丁 [{path,value}]，作用于 Apple 响应
    LOG_LIMIT: 12,          // 环形日志条数

    // ---------- 通用 ----------
    DEBUG: false            // true = 日志打印明文预览等
};

// ============================================================================
// 基础工具
// ============================================================================
function log(msg) {
    try {
        if (typeof console !== "undefined" && console.log) console.log("[iDays] " + msg);
    } catch (e) { }
}

function toHex(bytes) {
    var s = "";
    for (var i = 0; i < bytes.length; i++) {
        var h = bytes[i].toString(16);
        if (h.length < 2) h = "0" + h;
        s += h;
    }
    return s;
}

function hexToBytes(hex) {
    hex = hex.replace(/[^0-9a-fA-F]/g, "");
    if (hex.length % 2 !== 0) hex = hex.slice(0, hex.length - 1);
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
}

function toBytes(body) {
    if (body == null) return null;
    if (typeof Uint8Array !== "undefined" && body instanceof Uint8Array) return body;
    if (typeof body === "string") {
        var a = new Uint8Array(body.length);
        for (var i = 0; i < body.length; i++) a[i] = body.charCodeAt(i) & 0xff;
        return a;
    }
    if (typeof ArrayBuffer !== "undefined" && body instanceof ArrayBuffer) return new Uint8Array(body);
    return null;
}

function concatBytes(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0); out.set(b, a.length);
    return out;
}

function randomBytes(n) {
    var a = new Uint8Array(n);
    for (var i = 0; i < n; i++) a[i] = Math.floor(Math.random() * 256);
    return a;
}

// ---------- UTF-8 ----------
function utf8ToBytes(str) {
    var out = [];
    for (var i = 0; i < str.length; i++) {
        var c = str.charCodeAt(i);
        if (c < 0x80) out.push(c);
        else if (c < 0x800) { out.push(0xc0 | (c >> 6)); out.push(0x80 | (c & 0x3f)); }
        else if (c < 0xd800 || c >= 0xe000) {
            out.push(0xe0 | (c >> 12)); out.push(0x80 | ((c >> 6) & 0x3f)); out.push(0x80 | (c & 0x3f));
        } else {
            i++;
            var cp = 0x10000 + (((c & 0x3ff) << 10) | (str.charCodeAt(i) & 0x3ff));
            out.push(0xf0 | (cp >> 18)); out.push(0x80 | ((cp >> 12) & 0x3f));
            out.push(0x80 | ((cp >> 6) & 0x3f)); out.push(0x80 | (cp & 0x3f));
        }
    }
    return new Uint8Array(out);
}

function bytesToUtf8(bytes) {
    var out = "", i = 0;
    while (i < bytes.length) {
        var b = bytes[i++], cp;
        if (b < 0x80) cp = b;
        else if (b >= 0xc0 && b < 0xe0) cp = ((b & 0x1f) << 6) | (bytes[i++] & 0x3f);
        else if (b >= 0xe0 && b < 0xf0) cp = ((b & 0x0f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f);
        else {
            cp = ((b & 0x07) << 18) | ((bytes[i++] & 0x3f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f);
            cp -= 0x10000;
            out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
            continue;
        }
        out += String.fromCharCode(cp);
    }
    return out;
}

// ---------- Base64 ----------
var B64CH = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function bytesToB64(bytes) {
    var out = "", i = 0;
    for (; i + 2 < bytes.length; i += 3) {
        var n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
        out += B64CH[(n >> 18) & 63] + B64CH[(n >> 12) & 63] + B64CH[(n >> 6) & 63] + B64CH[n & 63];
    }
    var rem = bytes.length - i;
    if (rem === 1) {
        var n1 = bytes[i] << 16;
        out += B64CH[(n1 >> 18) & 63] + B64CH[(n1 >> 12) & 63] + "==";
    } else if (rem === 2) {
        var n2 = (bytes[i] << 16) | (bytes[i + 1] << 8);
        out += B64CH[(n2 >> 18) & 63] + B64CH[(n2 >> 12) & 63] + B64CH[(n2 >> 6) & 63] + "=";
    }
    return out;
}

// ============================================================================
// MD5（运行时用 sin 表生成常量）
// ============================================================================
var MD5_S = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
             5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
             4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
             6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
var MD5_K = null;
function md5K() {
    if (MD5_K) return MD5_K;
    MD5_K = new Array(64);
    for (var i = 0; i < 64; i++) MD5_K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296);
    return MD5_K;
}
function md5rotl(x, c) { return (x << c) | (x >>> (32 - c)); }
function md5hex(bytes) {
    var K = md5K();
    var a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    var bitLen = bytes.length * 8;
    var padLen = (((bitLen + 8) >> 6) + 1) << 6; // bytes of padded message
    var msg = new Uint8Array(padLen);
    msg.set(bytes);
    msg[bytes.length] = 0x80;
    // length 低 32 位小端
    msg[padLen - 8] = bitLen & 0xff;
    msg[padLen - 7] = (bitLen >>> 8) & 0xff;
    msg[padLen - 6] = (bitLen >>> 16) & 0xff;
    msg[padLen - 5] = (bitLen >>> 24) & 0xff;
    // 高 32 位（>2^32 bit 的极端情况，一般用不到）
    for (var p = padLen - 4; p < padLen; p++) msg[p] = 0;

    for (var off = 0; off < padLen; off += 64) {
        var M = new Array(16);
        for (var j = 0; j < 16; j++) {
            M[j] = msg[off + j * 4] | (msg[off + j * 4 + 1] << 8) | (msg[off + j * 4 + 2] << 16) | (msg[off + j * 4 + 3] << 24);
        }
        var A = a0, B = b0, C = c0, D = d0;
        for (var i = 0; i < 64; i++) {
            var F, g;
            if (i < 16) { F = (B & C) | (~B & D); g = i; }
            else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
            else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
            else { F = C ^ (B | (~D & 0xffffffff)); g = (7 * i) % 16; }
            F = (F + A + K[i] + M[g]) >>> 0;
            A = D; D = C; C = B;
            B = (B + md5rotl(F, MD5_S[i])) >>> 0;
        }
        a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
    }
    var out = "";
    var words = [a0, b0, c0, d0];
    for (var w = 0; w < 4; w++) {
        for (var b = 0; b < 4; b++) {
            var byte = (words[w] >>> (b * 8)) & 0xff;
            var h = byte.toString(16);
            if (h.length < 2) h = "0" + h;
            out += h;
        }
    }
    return out;
}

// ============================================================================
// AES（FIPS-197，128/192/256，S-Box 运行时生成）+ CBC + PKCS#7
// ============================================================================
var AES_CACHE = {};   // keyHex -> { sbox, invSbox, w, Nr }

function gmul(a, b) {
    var r = 0;
    for (var i = 0; i < 8; i++) {
        if (b & 1) r ^= a;
        var hi = a & 0x80;
        a = (a << 1) & 0xff;
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return r & 0xff;
}

function aesBuildSbox() {
    // GF(2^8) 指数/对数表 —— 生成元必须是 3（本原元）。
    // 注意：×2 不是本原元（orbit 只有 54 个元素），logT 会大面积空洞！
    var expT = new Array(256), logT = new Array(256);
    var x = 1;
    for (var i = 0; i < 255; i++) {
        expT[i] = x; logT[x] = i;
        var t = x << 1;
        if (t & 0x100) t ^= 0x11b;
        x = (t & 0xff) ^ x; // x3 = x·2 ^ x
    }
    var inv = new Array(256);
    inv[0] = 0;
    for (var i = 1; i < 256; i++) inv[i] = expT[(255 - logT[i]) % 255];
    var sbox = new Array(256);
    for (var i = 0; i < 256; i++) {
        var b = inv[i];
        sbox[i] = (b ^ ((b << 1) | (b >>> 7)) ^ ((b << 2) | (b >>> 6)) ^ ((b << 3) | (b >>> 5)) ^ ((b << 4) | (b >>> 4)) ^ 0x63) & 0xff;
    }
    var invSbox = new Array(256);
    for (var i = 0; i < 256; i++) invSbox[sbox[i]] = i;
    return { sbox: sbox, invSbox: invSbox };
}

function aesExpandKey(key) {
    var nk = key.length / 4;
    var nr = nk + 6; // 16→10, 24→12, 32→14
    var w = new Array(4 * (nr + 1));
    var i;
    for (i = 0; i < nk; i++) {
        w[i] = (key[4 * i] << 24) | (key[4 * i + 1] << 16) | (key[4 * i + 2] << 8) | key[4 * i + 3];
    }
    // Rcon
    var rcon = new Array(11);
    var r = 1;
    for (i = 1; i <= 10; i++) { rcon[i] = r; r = gmul(r, 2); }
    var tables = AES_SBOX;
    for (i = nk; i < 4 * (nr + 1); i++) {
        var t = w[i - 1];
        if (i % nk === 0) {
            // RotWord + SubWord + Rcon
            var s = ((t << 8) | (t >>> 24)) >>> 0; // rotl8: 大端字 [b0,b1,b2,b3] -> [b1,b2,b3,b0]
            t = ((tables.sbox[(s >>> 24) & 0xff] << 24) |
                 (tables.sbox[(s >>> 16) & 0xff] << 16) |
                 (tables.sbox[(s >>> 8) & 0xff] << 8) |
                 tables.sbox[s & 0xff]) >>> 0;
            t = (t ^ ((rcon[i / nk] << 24) >>> 0)) >>> 0;
        } else if (nk > 6 && i % nk === 4) {
            t = ((tables.sbox[(t >>> 24) & 0xff] << 24) |
                 (tables.sbox[(t >>> 16) & 0xff] << 16) |
                 (tables.sbox[(t >>> 8) & 0xff] << 8) |
                 tables.sbox[t & 0xff]) >>> 0;
        }
        w[i] = ((w[i - nk] ^ t) >>> 0);
    }
    return { w: w, Nr: nr };
}

var AES_SBOX = null;
function aesCtx(keyHex) {
    if (AES_CACHE[keyHex]) return AES_CACHE[keyHex];
    if (!AES_SBOX) AES_SBOX = aesBuildSbox();
    var key = hexToBytes(keyHex);
    if (key.length !== 16 && key.length !== 24 && key.length !== 32) return null;
    var sched = aesExpandKey(key);
    var ctx = { w: sched.w, Nr: sched.Nr };
    AES_CACHE[keyHex] = ctx;
    return ctx;
}

// state 布局：state[r*4 + c]，列 = 4 字节组
function aesAddRoundKey(state, w, round) {
    for (var c = 0; c < 4; c++) {
        var wc = w[round * 4 + c];
        for (var r = 0; r < 4; r++) {
            state[r * 4 + c] ^= (wc >>> (8 * (3 - r))) & 0xff;
        }
    }
}

function aesSubBytes(state, box) {
    for (var i = 0; i < 16; i++) state[i] = box[state[i]];
}

function aesShiftRows(state) {
    var t = new Array(16);
    for (var r = 0; r < 4; r++) {
        for (var c = 0; c < 4; c++) {
            t[r * 4 + c] = state[r * 4 + ((c + r) & 3)];
        }
    }
    for (var i = 0; i < 16; i++) state[i] = t[i];
}

function aesInvShiftRows(state) {
    var t = new Array(16);
    for (var r = 0; r < 4; r++) {
        for (var c = 0; c < 4; c++) {
            t[r * 4 + c] = state[r * 4 + ((c - r + 4) & 3)];
        }
    }
    for (var i = 0; i < 16; i++) state[i] = t[i];
}

function aesMixColumns(state) {
    for (var c = 0; c < 4; c++) {
        var a0 = state[c], a1 = state[4 + c], a2 = state[8 + c], a3 = state[12 + c];
        var t = a0 ^ a1 ^ a2 ^ a3;
        state[c]      = a0 ^ t ^ gmul(a0 ^ a1, 2);
        state[4 + c]  = a1 ^ t ^ gmul(a1 ^ a2, 2);
        state[8 + c]  = a2 ^ t ^ gmul(a2 ^ a3, 2);
        state[12 + c] = a3 ^ t ^ gmul(a3 ^ a0, 2);
    }
}

function aesInvMixColumns(state) {
    for (var c = 0; c < 4; c++) {
        var a0 = state[c], a1 = state[4 + c], a2 = state[8 + c], a3 = state[12 + c];
        // InvMixColumns = M^-1 左乘列向量，M^-1 首行 [14,11,13,9] 循环右移
        state[c]      = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
        state[4 + c]  = gmul(a0, 9)  ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
        state[8 + c]  = gmul(a0, 13) ^ gmul(a1, 9)  ^ gmul(a2, 14) ^ gmul(a3, 11);
        state[12 + c] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9)  ^ gmul(a3, 14);
    }
}

function aesEncryptBlock(ctx, input, off) {
    var state = new Array(16);
    for (var i = 0; i < 16; i++) state[i] = input[off + ((i & 3) << 2) + (i >> 2)]; // 列主序装载: state[r*4+c] = input[c*4+r]
    aesAddRoundKey(state, ctx.w, 0);
    for (var round = 1; round < ctx.Nr; round++) {
        aesSubBytes(state, AES_SBOX.sbox);
        aesShiftRows(state);
        aesMixColumns(state);
        aesAddRoundKey(state, ctx.w, round);
    }
    aesSubBytes(state, AES_SBOX.sbox);
    aesShiftRows(state);
    aesAddRoundKey(state, ctx.w, ctx.Nr);
    for (var i = 0; i < 16; i++) input[off + ((i & 3) << 2) + (i >> 2)] = state[i]; // 列主序写回（转置对合）
}

function aesDecryptBlock(ctx, input, off) {
    var state = new Array(16);
    for (var i = 0; i < 16; i++) state[i] = input[off + ((i & 3) << 2) + (i >> 2)]; // 列主序装载: state[r*4+c] = input[c*4+r]
    aesAddRoundKey(state, ctx.w, ctx.Nr);
    for (var round = ctx.Nr - 1; round >= 1; round--) {
        aesInvShiftRows(state);
        aesSubBytes(state, AES_SBOX.invSbox);
        aesAddRoundKey(state, ctx.w, round);
        aesInvMixColumns(state);
    }
    aesInvShiftRows(state);
    aesSubBytes(state, AES_SBOX.invSbox);
    aesAddRoundKey(state, ctx.w, 0);
    for (var i = 0; i < 16; i++) input[off + ((i & 3) << 2) + (i >> 2)] = state[i]; // 列主序写回（转置对合）
}

function aesCbcEncrypt(keyHex, iv, data) {
    var ctx = aesCtx(keyHex);
    if (!ctx) return null;
    var padLen = data.length + (16 - (data.length % 16));
    var buf = new Uint8Array(padLen);
    buf.set(data);
    var pv = 16 - (data.length % 16);
    for (var i = data.length; i < padLen; i++) buf[i] = pv;
    var prev = iv;
    for (var off = 0; off < padLen; off += 16) {
        var block = buf.slice(off, off + 16);
        for (var j = 0; j < 16; j++) block[j] ^= prev[j];
        aesEncryptBlock(ctx, block, 0);
        buf.set(block, off);
        prev = block;
    }
    return buf;
}

function aesCbcDecrypt(keyHex, iv, data) {
    var ctx = aesCtx(keyHex);
    if (!ctx) return null;
    if (data.length === 0 || data.length % 16 !== 0) return null;
    var out = new Uint8Array(data.length);
    var prev = iv;
    for (var off = 0; off < data.length; off += 16) {
        var block = data.slice(off, off + 16);
        aesDecryptBlock(ctx, block, 0);
        for (var j = 0; j < 16; j++) block[j] ^= prev[j];
        out.set(block, off);
        prev = data.slice(off, off + 16);
    }
    // PKCS#7 去padding
    var pv = out[out.length - 1];
    if (pv < 1 || pv > 16 || pv > out.length) return null;
    for (var k = out.length - pv; k < out.length; k++) {
        if (out[k] !== pv) return null;
    }
    return out.slice(0, out.length - pv);
}

// ============================================================================
// JSON 工具
// ============================================================================
function pathParts(path) { return path.split("."); }

function getPath(obj, path) {
    var cur = obj, parts = pathParts(path);
    for (var i = 0; i < parts.length; i++) {
        if (cur == null) return undefined;
        cur = cur[parts[i]];
    }
    return cur;
}

function setPath(obj, path, value) {
    var parts = pathParts(path);
    var cur = obj;
    for (var i = 0; i < parts.length - 1; i++) {
        if (cur[parts[i]] == null) {
            cur[parts[i]] = (/^\d+$/.test(parts[i + 1])) ? [] : {};
        }
        cur = cur[parts[i]];
    }
    cur[parts[parts.length - 1]] = value;
}

var PRO_KEY_RE = /pro|premium|vip|unlock|paid|purchase|subscri|licen[sc]e|iap|is_pay|ispaid/i;

function scanProPaths(obj, prefix, out, depth) {
    if (out.length >= 60 || depth > 8 || obj == null) return;
    if (Object.prototype.toString.call(obj) === "[object Array]") {
        for (var i = 0; i < obj.length && i < 30; i++) {
            scanProPaths(obj[i], prefix + "[" + i + "]", out, depth + 1);
        }
        return;
    }
    if (Object.prototype.toString.call(obj) !== "[object Object]") return;
    for (var k in obj) {
        if (!Object.prototype.hasOwnProperty.call(obj, k)) continue;
        var p = prefix ? prefix + "." + k : k;
        var v = obj[k];
        if (v != null && Object.prototype.toString.call(v) === "[object Object]") {
            scanProPaths(v, p, out, depth + 1);
        } else if (PRO_KEY_RE.test(k)) {
            var sv;
            try { sv = JSON.stringify(v); } catch (e) { sv = String(v); }
            if (sv && sv.length > 120) sv = sv.slice(0, 120) + "...";
            out.push(p + " = " + sv);
        }
    }
}

// ============================================================================
// 配置解析
// ============================================================================
function cfgKeyHex() {
    var arg = (typeof $argument !== "undefined" && $argument) ? String($argument) : "";
    var m = /key\s*=\s*([0-9a-fA-F]{32,64})/i.exec(arg);
    if (m) return m[1].toLowerCase();
    if (CFG.CLHAZE_KEY_HEX) return CFG.CLHAZE_KEY_HEX.toLowerCase();
    return "";
}

function headerGet(headers, name) {
    if (!headers) return undefined;
    var lk = name.toLowerCase();
    for (var k in headers) {
        if (Object.prototype.hasOwnProperty.call(headers, k) && k.toLowerCase() === lk) return headers[k];
    }
    return undefined;
}

function headerSet(headers, name, value) {
    var lk = name.toLowerCase();
    var found = false;
    for (var k in headers) {
        if (Object.prototype.hasOwnProperty.call(headers, k) && k.toLowerCase() === lk) {
            headers[k] = value; found = true;
        }
    }
    if (!found) headers[name] = value;
}

function headerDelete(headers, name) {
    var lk = name.toLowerCase();
    for (var k in headers) {
        if (Object.prototype.hasOwnProperty.call(headers, k) && k.toLowerCase() === lk) {
            delete headers[k];
        }
    }
}

function cloneHeaders(h) {
    var out = {};
    if (!h) return out;
    for (var k in h) {
        if (Object.prototype.hasOwnProperty.call(h, k)) out[k] = h[k];
    }
    return out;
}

// ============================================================================
// Layer A — clhaze 解密/重写
// ============================================================================
function onClhaze() {
    var url = ($request && $request.url) || "";
    var body = $response && $response.body;
    var ct = toBytes(body);

    if (typeof body === "string" && /clhaze/i.test(String(headerGet($response.headers, "content-type") || ""))) {
        log("WARN: clhaze 响应 body 是字符串 —— 请在 [Script] 行开启 binary-body-mode = true");
    }
    if (!ct || ct.length === 0) {
        log("clhaze: 空 body, " + url);
        $done({});
        return;
    }

    var keyHex = cfgKeyHex();
    if (!keyHex) {
        log("clhaze: 未配置密钥 (CFG.CLHAZE_KEY_HEX 或 argument key=<hex>)，透传。url=" + url);
        $done({});
        return;
    }
    if (ct.length % 16 !== 0) {
        log("clhaze: body 长度 " + ct.length + " 非 16 倍数（可能不是 clhaze 信封），透传");
        $done({});
        return;
    }

    var iv, ctData;
    if (CFG.CLHAZE_IV_MODE === "prepend") {
        iv = ct.slice(0, 16);
        ctData = ct.slice(16);
    } else {
        iv = new Uint8Array(16);
        ctData = ct;
    }

    var pt = aesCbcDecrypt(keyHex, iv, ctData);
    if (!pt) {
        log("clhaze: 解密失败/PKCS7 无效 —— 密钥或 IV 模式不对。url=" + url + " len=" + ct.length);
        $done({});
        return;
    }

    if (pt[0] === 0x1f && pt[1] === 0x8b) {
        log("clhaze: 明文是 gzip（AES 层对了，还需 inflate；见 README）。url=" + url);
        $done({});
        return;
    }

    var text = bytesToUtf8(pt);
    var json;
    try { json = JSON.parse(text); } catch (e) {
        log("clhaze: 明文非 JSON（前 80 字节: " + bytesToUtf8(pt.slice(0, 80)) + "）url=" + url);
        $done({});
        return;
    }

    var shortUrl = url.replace(/^https?:\/\/[^/]+/, "");
    log("clhaze: OK " + shortUrl + " 明文 " + pt.length + "B" + (CFG.DEBUG ? "\n" + text.slice(0, 500) : ""));

    if (CFG.PRO_SCAN) {
        var hits = [];
        scanProPaths(json, "", hits, 0);
        if (hits.length) {
            log("clhaze: Pro 候选字段:\n  " + hits.join("\n  "));
        } else {
            log("clhaze: 未发现 Pro 候选字段（此响应可能无关）");
        }
    }

    if (CFG.PRO_PATCHES && CFG.PRO_PATCHES.length) {
        var changed = false;
        for (var i = 0; i < CFG.PRO_PATCHES.length; i++) {
            var patch = CFG.PRO_PATCHES[i];
            var oldVal = getPath(json, patch.path);
            setPath(json, patch.path, patch.value);
            var nowVal = getPath(json, patch.path);
            if (JSON.stringify(oldVal) !== JSON.stringify(nowVal)) {
                changed = true;
                log("clhaze: patch " + patch.path + ": " + JSON.stringify(oldVal) + " -> " + JSON.stringify(patch.value));
            }
        }
        if (changed) {
            var newJson = utf8ToBytes(JSON.stringify(json));
            var iv2 = randomBytes(16);
            var enc = aesCbcEncrypt(keyHex, iv2, newJson);
            if (!enc) { log("clhaze: 重加密失败"); $done({}); return; }
            var out = concatBytes(iv2, enc);
            var headers = cloneHeaders($response.headers);
            headerDelete(headers, "content-length");
            headerDelete(headers, "content-encoding");
            if (CFG.ETAG_MODE === "md5") {
                headerSet(headers, "etag", 'W/"' + md5hex(out) + '"');
            }
            log("clhaze: 重写 " + shortUrl + " -> " + out.length + "B, ETag=" + CFG.ETAG_MODE);
            $done({ body: out, headers: headers });
            return;
        }
    }
    $done({});
}

// ============================================================================
// Layer B — Apple IAP 记录/重写
// ============================================================================
function ringPush(entry) {
    var key = "idays_iap_ring";
    var ring = [];
    try {
        var raw = $persistentStore.read(key);
        if (raw) ring = JSON.parse(raw);
    } catch (e) { ring = []; }
    ring.push(entry);
    while (ring.length > CFG.LOG_LIMIT) ring.shift();
    try { $persistentStore.write(JSON.stringify(ring), key); } catch (e) { }
}

function onApple() {
    var url = ($request && $request.url) || "";
    var method = ($request && $request.method) || "GET";
    var status = $response ? $response.status : 0;
    var headers = ($response && $response.headers) || {};
    var ctRaw = toBytes($response ? $response.body : null);
    var ctype = String(headerGet(headers, "content-type") || "");

    if (CFG.APPLE_LOG) {
        var preview = "";
        if (ctRaw && ctRaw.length) {
            var n = Math.min(ctRaw.length, 512);
            preview = toHex(ctRaw.slice(0, n));
            log("APPLE-IAP: " + method + " " + status + " " + url);
            log("  content-type=" + ctype + " len=" + ctRaw.length);
            log("  body[0:" + n + "]=" + preview);
            if (CFG.DEBUG && ctype.indexOf("json") >= 0) {
                log("  text=" + bytesToUtf8(ctRaw.slice(0, n)));
            }
            ringPush({
                t: Date.now(),
                url: url,
                method: method,
                status: status,
                ctype: ctype,
                len: ctRaw.length,
                b64: bytesToB64(ctRaw.slice(0, CFG.APPLE_MAX_DUMP))
            });
        } else {
            log("APPLE-IAP: " + method + " " + status + " " + url + " (无 body)");
        }
        if (CFG.APPLE_NOTIFY) {
            try {
                $notification.post("iDays IAP", method + " " + status,
                    url.slice(0, 120) + (ctRaw ? "\nlen=" + ctRaw.length : ""));
            } catch (e) { }
        }
    }

    // ---- 重写钩子 ----
    if (!ctRaw || ctRaw.length === 0) { $done({}); return; }

    // verifyReceipt 伪造
    if (/\/verifyReceipt/i.test(url) && CFG.FORCE_RECEIPT) {
        var tpl = CFG.RECEIPT_TEMPLATE;
        if (!tpl) {
            tpl = {
                status: 0,
                receipt: {
                    receipt_type: "Production",
                    adam_id: 0,
                    app_item_id: 0,
                    bundle_id: "com.example.idays",
                    receipt_creation_date_ms: "1700000000000",
                    in_app: [{
                        product_id: "com.example.idays.pro",
                        transaction_id: "1000000000000000",
                        original_transaction_id: "1000000000000000",
                        purchase_date_ms: "1700000000000",
                        original_purchase_date_ms: "1700000000000",
                        expires_date_ms: "1999999999999"
                    }]
                }
            };
        }
        if (typeof tpl === "string") {
            try { tpl = JSON.parse(tpl); } catch (e) { tpl = null; }
        }
        if (tpl) {
            var fake = utf8ToBytes(JSON.stringify(tpl));
            var fh = cloneHeaders(headers);
            headerSet(fh, "content-type", "application/json; charset=utf-8");
            headerDelete(fh, "content-length");
            headerDelete(fh, "content-encoding");
            log("APPLE-IAP: verifyReceipt 伪造回执 -> " + fake.length + "B");
            $done({ body: fake, headers: fh });
            return;
        }
    }

    // 通用 JSON 补丁
    if (CFG.APPLE_PATCHES && CFG.APPLE_PATCHES.length && ctype.indexOf("json") >= 0) {
        try {
            var json = JSON.parse(bytesToUtf8(ctRaw));
            var changed = false;
            for (var i = 0; i < CFG.APPLE_PATCHES.length; i++) {
                var patch = CFG.APPLE_PATCHES[i];
                var oldVal = getPath(json, patch.path);
                setPath(json, patch.path, patch.value);
                if (JSON.stringify(oldVal) !== JSON.stringify(getPath(json, patch.path))) {
                    changed = true;
                    log("APPLE-IAP: patch " + patch.path + " on " + url);
                }
            }
            if (changed) {
                var nb = utf8ToBytes(JSON.stringify(json));
                var hh = cloneHeaders(headers);
                headerDelete(hh, "content-length");
                headerDelete(hh, "content-encoding");
                $done({ body: nb, headers: hh });
                return;
            }
        } catch (e) {
            log("APPLE-IAP: JSON patch 失败: " + e);
        }
    }

    $done({});
}

// ============================================================================
// 自检（FIPS-197 / RFC 1321 已知答案）
// ============================================================================
function selftest() {
    var results = [];
    // AES-128 KAT (FIPS-197 C.1): key 00..0f, pt 00112233..eeff -> 69c4e0d86a7b0430d8cdb78070b4c55a
    var key = hexToBytes("000102030405060708090a0b0c0d0e0f");
    var pt = hexToBytes("00112233445566778899aabbccddeeff");
    var ctx = aesCtx(toHex(key));
    if (!ctx) { results.push("aesCtx:null"); return results; }
    var blk = pt.slice(0);
    aesEncryptBlock(ctx, blk, 0);
    var enc = toHex(blk);
    results.push(enc === "69c4e0d86a7b0430d8cdb78070b4c55a" ? "aes128:OK" : "aes128:FAIL(" + enc + ")");
    aesDecryptBlock(ctx, blk, 0);
    results.push(toHex(blk) === "00112233445566778899aabbccddeeff" ? "aes128dec:OK" : "aes128dec:FAIL");
    // CBC 往返
    var k2 = "000102030405060708090a0b0c0d0e0f";
    var iv = new Uint8Array(16);
    var data = utf8ToBytes("hello idays iap clhaze rewrite!!"); // 31B -> pad 32
    var c = aesCbcEncrypt(k2, iv, data);
    var back = aesCbcDecrypt(k2, iv, c);
    results.push(back && bytesToUtf8(back) === "hello idays iap clhaze rewrite!!" ? "cbc:OK" : "cbc:FAIL");
    // AES-256 KAT (FIPS-197 C.3)
    var key32 = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    var ctx32 = aesCtx(toHex(key32));
    var blk32 = pt.slice(0);
    aesEncryptBlock(ctx32, blk32, 0);
    results.push(toHex(blk32) === "8ea2b7ca516745bfeafc49904b496089" ? "aes256:OK" : "aes256:FAIL(" + toHex(blk32) + ")");
    // MD5 KAT
    var m1 = md5hex(new Uint8Array(0));
    results.push(m1 === "d41d8cd98f00b204e9800998ecf8427e" ? "md5-empty:OK" : "md5-empty:FAIL(" + m1 + ")");
    var m2 = md5hex(utf8ToBytes("abc"));
    results.push(m2 === "900150983cd24fb0d6963f7d28e17f72" ? "md5-abc:OK" : "md5-abc:FAIL(" + m2 + ")");
    // Base64
    var b = bytesToB64(utf8ToBytes("foo bar baz"));
    results.push(b === "Zm9vIGJhciBiYXo=" ? "b64:OK" : "b64:FAIL(" + b + ")");
    return results;
}

// ============================================================================
// 入口
// ============================================================================
function main() {
    try {
        var st = selftest();
        var bad = [];
        for (var i = 0; i < st.length; i++) {
            if (st[i].indexOf(":OK") < 0) bad.push(st[i]);
        }
        if (bad.length) log("SELFTEST FAIL: " + bad.join(", "));
        else if (CFG.DEBUG) log("selftest: " + st.join(" "));
    } catch (e) {
        log("selftest error: " + e);
    }

    var url = ($request && $request.url) || "";
    try {
        if (/icity-sync\.2q10\.com|clsync-dmtr\.2q10\.com/.test(url)) {
            onClhaze();
            return;
        }
        if (/\.itunes\.apple\.com|\.apps\.apple\.com/.test(url)) {
            onApple();
            return;
        }
        $done({});
    } catch (e) {
        log("FATAL: " + e + (e && e.stack ? "\n" + e.stack : ""));
        try { $done({}); } catch (e2) { }
    }
}

if (typeof $request !== "undefined" && $request) {
    main();
}