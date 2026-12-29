// ==UserScript==
// @name         百家姓暗号·核心价值观·与佛论禅 就地解密
// @name:en      Cipher Decoder (Baijiaxing / Core Values / Foyue)
// @namespace    loadingi.local
// @version      0.6.3
// @description  自动识别百家姓暗号、核心价值观、佛曰/如是我闻/佛又曰密文并直接就地解密（两段式翡翠绿组件：明文框+复制/还原原文切换，类型整合进按钮，可切徽标模式）；裸磁力哈希自动补全火车头 magnet:?xt=urn:btih:；选中文本工具条默认关闭（Alt+Shift+D 开关），发帖输入框可明文↔密文转换；emoji/标点小链接补网盘胶囊、同背景色隐藏文字显形。纯本地计算，零外部请求。
// @description:en  Directly decode Baijiaxing / Core Values / Foyue / Rushiwowen / Foyouyue ciphers in place in a two-part emerald component (plaintext box, copy/restore-original toggle with the cipher type in the button); complete bare magnet hashes with the magnet:?xt=urn:btih: head; selection toolbar off by default (Alt+Shift+D to toggle), posting-box converter included. Fully local, no network requests.
// @author       loadingi
// @match        *://*/*
// @run-at       document-idle
// @grant        GM_registerMenuCommand
// @grant        GM_getValue
// @grant        GM_setValue
// @license      MIT
// @homepageURL  https://github.com/Chris-C1108/cipher-decoder
// @supportURL   https://github.com/Chris-C1108/cipher-decoder/issues
// @updateURL    https://wget.la/https://raw.githubusercontent.com/Chris-C1108/cipher-decoder/main/cipher-decoder.user.js
// @downloadURL  https://wget.la/https://raw.githubusercontent.com/Chris-C1108/cipher-decoder/main/cipher-decoder.user.js
// ==/UserScript==

(function () {
  'use strict';

  /* ============================================================
   * 编解码层（纯函数，无 DOM 依赖，可在 Node 中测试）
   * 算法出处见 README：百家姓暗号 bjxah.com 对照表；
   * 核心价值观 sym233/core-values-encoder 原版；
   * 与佛论禅系：佛曰 V1 / 如是我闻 V2 参考 lersh/TudouCode、
   * playGitboy/YuFoLunChan；佛又曰（Takuron 重制版）/ 佛曰加密版
   * 为 CryptoJS 口令式 AES + base64 佛字替换（默认密钥 takuron.top）。
   * 密钥/字表为互通必需的事实数据，代码为本脚本独立实现；
   * LZMA 压缩/解压内嵌 LZMA-JS 未压缩版（MIT，见下方版权声明）。
   * ============================================================ */

  // ---------- 百家姓暗号 ----------
  const BJX_CHARSET = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-_+=/?#%&*:|';
  const BJX_SURNAMES = '赵钱孙李周吴郑王冯陈褚卫蒋沈韩杨朱秦尤许何吕施张孔曹严华金魏陶姜戚谢邹喻福水窦章云苏潘葛奚范彭郎鲁韦昌马苗凤花方俞任袁柳唐罗薛伍余米贝姚孟顾尹江钟竺赖';
  const BJX_ENC = new Map([...BJX_CHARSET].map((c, i) => [c, BJX_SURNAMES[i]]));
  const BJX_DEC = new Map([...BJX_SURNAMES].map((c, i) => [c, BJX_CHARSET[i]]));

  function bjxEncode(text) {
    let out = '';
    for (const ch of text) {
      if (BJX_ENC.has(ch)) {
        out += BJX_ENC.get(ch);
      } else {
        // 表外字符先 percent 转义（UTF-8，大写十六进制，与 bjxah.com 一致）
        for (const byte of new TextEncoder().encode(ch)) {
          for (const esc of '%' + byte.toString(16).toUpperCase().padStart(2, '0')) {
            out += BJX_ENC.get(esc);
          }
        }
      }
    }
    return out;
  }

  function bjxDecode(code) {
    let out = '';
    for (const ch of code) {
      const c = BJX_DEC.get(ch);
      if (c === undefined) throw new Error('非百家姓暗号字符: ' + ch);
      out += c;
    }
    return out;
  }

  // ---------- 核心价值观（sym233 原版） ----------
  const CV_VALUES = '富强民主文明和谐自由平等公正法治爱国敬业诚信友善';
  const CV_WORDS = [];
  for (let i = 0; i < 12; i++) CV_WORDS.push(CV_VALUES.slice(2 * i, 2 * i + 2));

  function cvEncode(text) {
    const bytes = new TextEncoder().encode(text);
    let out = '';
    for (const byte of bytes) {
      for (const hexCh of byte.toString(16).toUpperCase().padStart(2, '0')) {
        const n = parseInt(hexCh, 16);
        if (n < 10) {
          out += CV_WORDS[n];
        } else if (Math.random() >= 0.5) {
          // 原版随机二选一：[10, n-10] 或 [11, n-6]
          out += CV_WORDS[10] + CV_WORDS[n - 10];
        } else {
          out += CV_WORDS[11] + CV_WORDS[n - 6];
        }
      }
    }
    return out;
  }

  function cvDecode(code) {
    const clean = code.replace(/\s+/g, '');
    if (!clean || clean.length % 2 !== 0) throw new Error('核心价值观密文长度不合法');
    const duo = [];
    for (let i = 0; i < clean.length; i += 2) {
      const word = clean.slice(i, i + 2);
      const d = CV_WORDS.indexOf(word);
      if (d === -1) throw new Error('非核心价值观词: ' + word);
      duo.push(d);
    }
    let hex = '';
    for (let i = 0; i < duo.length; i++) {
      const d = duo[i];
      if (d < 10) {
        hex += d.toString(16).toUpperCase();
      } else {
        const next = duo[++i];
        if (next === undefined) throw new Error('核心价值观密文截断');
        const v = d === 10 ? next + 10 : next + 6;
        if (v < 10 || v > 15) throw new Error('核心价值观密文数值不合法');
        hex += v.toString(16).toUpperCase();
      }
    }
    if (hex.length % 2 !== 0) throw new Error('核心价值观密文 hex 长度为奇数');
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
    // fatal:true 保证无效 UTF-8 时抛错，用于误报控制
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  }

  // ---------- AES-256-CBC（纯 JS 实现，同步、非安全上下文可用） ----------
  // 取舍：WebCrypto 在 http 等非安全上下文不可用且为异步；佛曰密文
  // 常见于普通论坛页，故内嵌纯 JS。数据量小，性能足够。
  const AES_SBOX = new Uint8Array(256);
  const AES_INV_SBOX = new Uint8Array(256);
  (function buildSbox() {
    const rotl = (x, n) => ((x << n) | (x >> (8 - n))) & 0xff;
    let p = 1, q = 1;
    do {
      p = (p ^ ((p << 1) & 0xff) ^ (p & 0x80 ? 0x1b : 0)) & 0xff;
      q ^= (q << 1) & 0xff; q ^= (q << 2) & 0xff; q ^= (q << 4) & 0xff;
      q ^= q & 0x80 ? 0x09 : 0; q &= 0xff;
      AES_SBOX[p] = (q ^ rotl(q, 1) ^ rotl(q, 2) ^ rotl(q, 3) ^ rotl(q, 4) ^ 0x63) & 0xff;
    } while (p !== 1);
    AES_SBOX[0] = 0x63;
    for (let i = 0; i < 256; i++) AES_INV_SBOX[AES_SBOX[i]] = i;
  })();

  function gfMul(a, b) {
    let r = 0;
    while (b) {
      if (b & 1) r ^= a;
      a = ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;
      b >>= 1;
    }
    return r;
  }

  function aesExpandKey(key) { // key: 32 字节 -> 240 字节轮密钥
    const w = new Uint8Array(240);
    w.set(key);
    let rcon = 1;
    for (let i = 8; i < 60; i++) {
      let t0 = w[4 * (i - 1)], t1 = w[4 * (i - 1) + 1], t2 = w[4 * (i - 1) + 2], t3 = w[4 * (i - 1) + 3];
      if (i % 8 === 0) {
        const tmp = t0;
        t0 = AES_SBOX[t1] ^ rcon; t1 = AES_SBOX[t2]; t2 = AES_SBOX[t3]; t3 = AES_SBOX[tmp];
        rcon = gfMul(rcon, 2);
      } else if (i % 8 === 4) {
        t0 = AES_SBOX[t0]; t1 = AES_SBOX[t1]; t2 = AES_SBOX[t2]; t3 = AES_SBOX[t3];
      }
      w[4 * i] = w[4 * (i - 8)] ^ t0;
      w[4 * i + 1] = w[4 * (i - 8) + 1] ^ t1;
      w[4 * i + 2] = w[4 * (i - 8) + 2] ^ t2;
      w[4 * i + 3] = w[4 * (i - 8) + 3] ^ t3;
    }
    return w;
  }

  function aesCryptBlock(block, roundKeys, decrypt) {
    const s = new Uint8Array(block);
    const addRK = (round) => { for (let i = 0; i < 16; i++) s[i] ^= roundKeys[16 * round + i]; };
    const sub = (box) => { for (let i = 0; i < 16; i++) s[i] = box[s[i]]; };
    const shift = (inv) => {
      const t = new Uint8Array(s);
      for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) {
        const src = inv ? (c - r + 4) % 4 : (c + r) % 4;
        s[r + 4 * c] = t[r + 4 * src];
      }
    };
    const mix = (inv) => {
      for (let c = 0; c < 4; c++) {
        const a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        if (!inv) {
          s[4 * c] = gfMul(a[0], 2) ^ gfMul(a[1], 3) ^ a[2] ^ a[3];
          s[4 * c + 1] = a[0] ^ gfMul(a[1], 2) ^ gfMul(a[2], 3) ^ a[3];
          s[4 * c + 2] = a[0] ^ a[1] ^ gfMul(a[2], 2) ^ gfMul(a[3], 3);
          s[4 * c + 3] = gfMul(a[0], 3) ^ a[1] ^ a[2] ^ gfMul(a[3], 2);
        } else {
          s[4 * c] = gfMul(a[0], 14) ^ gfMul(a[1], 11) ^ gfMul(a[2], 13) ^ gfMul(a[3], 9);
          s[4 * c + 1] = gfMul(a[0], 9) ^ gfMul(a[1], 14) ^ gfMul(a[2], 11) ^ gfMul(a[3], 13);
          s[4 * c + 2] = gfMul(a[0], 13) ^ gfMul(a[1], 9) ^ gfMul(a[2], 14) ^ gfMul(a[3], 11);
          s[4 * c + 3] = gfMul(a[0], 11) ^ gfMul(a[1], 13) ^ gfMul(a[2], 9) ^ gfMul(a[3], 14);
        }
      }
    };
    if (!decrypt) {
      addRK(0);
      for (let round = 1; round < 14; round++) { sub(AES_SBOX); shift(false); mix(false); addRK(round); }
      sub(AES_SBOX); shift(false); addRK(14);
    } else {
      addRK(14);
      for (let round = 13; round >= 1; round--) { shift(true); sub(AES_INV_SBOX); addRK(round); mix(true); }
      shift(true); sub(AES_INV_SBOX); addRK(0);
    }
    return s;
  }

  function aesCbcEncrypt(data, key, iv) { // PKCS7
    const pad = 16 - (data.length % 16);
    const padded = new Uint8Array(data.length + pad);
    padded.set(data); padded.fill(pad, data.length);
    const rk = aesExpandKey(key);
    const out = new Uint8Array(padded.length);
    let prev = iv;
    for (let off = 0; off < padded.length; off += 16) {
      const block = new Uint8Array(16);
      for (let i = 0; i < 16; i++) block[i] = padded[off + i] ^ prev[i];
      prev = aesCryptBlock(block, rk, false);
      out.set(prev, off);
    }
    return out;
  }

  function aesCbcDecrypt(data, key, iv) {
    if (!data.length || data.length % 16 !== 0) throw new Error('密文字节数不是 16 的倍数');
    const rk = aesExpandKey(key);
    const out = new Uint8Array(data.length);
    let prev = iv;
    for (let off = 0; off < data.length; off += 16) {
      const block = data.slice(off, off + 16);
      const dec = aesCryptBlock(block, rk, true);
      for (let i = 0; i < 16; i++) out[off + i] = dec[i] ^ prev[i];
      prev = block;
    }
    const pad = out[out.length - 1];
    if (pad < 1 || pad > 16) throw new Error('PKCS7 填充不合法');
    for (let i = out.length - pad; i < out.length; i++) {
      if (out[i] !== pad) throw new Error('PKCS7 填充不合法');
    }
    return out.slice(0, out.length - pad);
  }


  /* ============================================================
   * 内嵌第三方库：LZMA-JS 未压缩版（src/lzma_worker.js，双向压缩/解压）
   * 来源 https://github.com/LZMA-JS/LZMA-JS （npm 包 lzma 2.3.2）
   * 许可证 MIT，版权声明保留如下（原文件头）：
   *   © 2015 Nathan Rugg <nmrugg@gmail.com> | MIT
   *   See LICENSE for more details.
   * 适配：var LZMA 改 const LZMA_JS；删除末尾全局导出行；
   * 库内以全局 LZMA.disableEndMark 控制结束标记，此处预置
   * disableEndMark 使压缩流不写结束标记，与 7z 容器形态一致
   * （靠 Header 里的解压大小定界）。其余代码未改动、未压缩。
   * ============================================================ */
  const LZMA = { disableEndMark: true };
/// © 2015 Nathan Rugg <nmrugg@gmail.com> | MIT
/// See LICENSE for more details.

/* jshint noarg:true, boss:true, unused:strict, strict:true, undef:true, noarg: true, forin:true, evil:true, newcap:false, -W041, -W021, worker:true, browser:true, node:true */

/* global setImmediate, setTimeout, window, onmessage */

/** xs */
///NOTE: This is the master file that is used to generate lzma-c.js and lzma-d.js.
///      Comments are used to determine which parts are to be removed.
///
/// cs-ce (compression start-end)
/// ds-de (decompression start-end)
/// xs-xe (only in this file start-end)
/// co    (compression only)
/// do    (decompression only)
/** xe */

const LZMA_JS = (function () {
  
    "use strict";
  
    var /** cs */
        action_compress   = 1,
        /** ce */
        /** ds */
        action_decompress = 2,
        /** de */
        action_progress   = 3,
        wait = typeof setImmediate == "function" ? setImmediate : setTimeout,
        __4294967296 = 4294967296,
        N1_longLit = [4294967295, -__4294967296],
        /** cs */
        MIN_VALUE = [0, -9223372036854775808],
        /** ce */
        P0_longLit = [0, 0],
        P1_longLit = [1, 0];
  
    function update_progress(percent, cbn) {
        postMessage({
            action: action_progress,
            cbn: cbn,
            result: percent
        });
    }
  
    function initDim(len) {
        ///NOTE: This is MUCH faster than "new Array(len)" in newer versions of v8 (starting with Node.js 0.11.15, which uses v8 3.28.73).
        var a = [];
        a[len - 1] = undefined;
        return a;
    }
  
    function add(a, b) {
        return create(a[0] + b[0], a[1] + b[1]);
    }
  
    /** cs */
    function and(a, b) {
        return makeFromBits(~~Math.max(Math.min(a[1] / __4294967296, 2147483647), -2147483648) & ~~Math.max(Math.min(b[1] / __4294967296, 2147483647), -2147483648), lowBits_0(a) & lowBits_0(b));
    }
    /** ce */
  
    function compare(a, b) {
        var nega, negb;
        if (a[0] == b[0] && a[1] == b[1]) {
            return 0;
        }
        nega = a[1] < 0;
        negb = b[1] < 0;
        if (nega && !negb) {
            return -1;
        }
        if (!nega && negb) {
            return 1;
        }
        if (sub(a, b)[1] < 0) {
            return -1;
        }
        return 1;
    }
  
    function create(valueLow, valueHigh) {
        var diffHigh, diffLow;
        valueHigh %= 1.8446744073709552E19;
        valueLow %= 1.8446744073709552E19;
        diffHigh = valueHigh % __4294967296;
        diffLow = Math.floor(valueLow / __4294967296) * __4294967296;
        valueHigh = valueHigh - diffHigh + diffLow;
        valueLow = valueLow - diffLow + diffHigh;
        while (valueLow < 0) {
            valueLow += __4294967296;
            valueHigh -= __4294967296;
        }
        while (valueLow > 4294967295) {
            valueLow -= __4294967296;
            valueHigh += __4294967296;
        }
        valueHigh = valueHigh % 1.8446744073709552E19;
        while (valueHigh > 9223372032559808512) {
            valueHigh -= 1.8446744073709552E19;
        }
        while (valueHigh < -9223372036854775808) {
            valueHigh += 1.8446744073709552E19;
        }
        return [valueLow, valueHigh];
    }
  
    /** cs */
    function eq(a, b) {
        return a[0] == b[0] && a[1] == b[1];
    }
    /** ce */
    function fromInt(value) {
        if (value >= 0) {
            return [value, 0];
        } else {
            return [value + __4294967296, -__4294967296];
        }
    }
  
    function lowBits_0(a) {
        if (a[0] >= 2147483648) {
            return ~~Math.max(Math.min(a[0] - __4294967296, 2147483647), -2147483648);
        } else {
            return ~~Math.max(Math.min(a[0], 2147483647), -2147483648);
        }
    }
    /** cs */
    function makeFromBits(highBits, lowBits) {
        var high, low;
        high = highBits * __4294967296;
        low = lowBits;
        if (lowBits < 0) {
            low += __4294967296;
        }
        return [low, high];
    }
  
    function pwrAsDouble(n) {
        if (n <= 30) {
            return 1 << n;
        } else {
            return pwrAsDouble(30) * pwrAsDouble(n - 30);
        }
    }
  
    function shl(a, n) {
        var diff, newHigh, newLow, twoToN;
        n &= 63;
        if (eq(a, MIN_VALUE)) {
            if (!n) {
                return a;
            }
            return P0_longLit;
        }
        if (a[1] < 0) {
            throw new Error("Neg");
        }
        twoToN = pwrAsDouble(n);
        newHigh = a[1] * twoToN % 1.8446744073709552E19;
        newLow = a[0] * twoToN;
        diff = newLow - newLow % __4294967296;
        newHigh += diff;
        newLow -= diff;
        if (newHigh >= 9223372036854775807) {
            newHigh -= 1.8446744073709552E19;
        }
        return [newLow, newHigh];
    }
  
    function shr(a, n) {
        var shiftFact;
        n &= 63;
        shiftFact = pwrAsDouble(n);
        return create(Math.floor(a[0] / shiftFact), a[1] / shiftFact);
    }
  
    function shru(a, n) {
        var sr;
        n &= 63;
        sr = shr(a, n);
        if (a[1] < 0) {
            sr = add(sr, shl([2, 0], 63 - n));
        }
        return sr;
    }
  
    /** ce */
  
    function sub(a, b) {
        return create(a[0] - b[0], a[1] - b[1]);
    }
  
    function $ByteArrayInputStream(this$static, buf) {
        this$static.buf = buf;
        this$static.pos = 0;
        this$static.count = buf.length;
        return this$static;
    }
  
    /** ds */
    function $read(this$static) {
        if (this$static.pos >= this$static.count)
            return -1;
        return this$static.buf[this$static.pos++] & 255;
    }
    /** de */
    /** cs */
    function $read_0(this$static, buf, off, len) {
        if (this$static.pos >= this$static.count)
            return -1;
        len = Math.min(len, this$static.count - this$static.pos);
        arraycopy(this$static.buf, this$static.pos, buf, off, len);
        this$static.pos += len;
        return len;
    }
    /** ce */
  
    function $ByteArrayOutputStream(this$static) {
        this$static.buf = initDim(32);
        this$static.count = 0;
        return this$static;
    }
  
    function $toByteArray(this$static) {
        var data = this$static.buf;
        data.length = this$static.count;
        return data;
    }
  
    /** cs */
    function $write(this$static, b) {
        this$static.buf[this$static.count++] = b << 24 >> 24;
    }
    /** ce */
  
    function $write_0(this$static, buf, off, len) {
        arraycopy(buf, off, this$static.buf, this$static.count, len);
        this$static.count += len;
    }
  
    /** cs */
    function $getChars(this$static, srcBegin, srcEnd, dst, dstBegin) {
        var srcIdx;
        for (srcIdx = srcBegin; srcIdx < srcEnd; ++srcIdx) {
            dst[dstBegin++] = this$static.charCodeAt(srcIdx);
        }
    }
    /** ce */
  
    function arraycopy(src, srcOfs, dest, destOfs, len) {
        for (var i = 0; i < len; ++i) {
            dest[destOfs + i] = src[srcOfs + i];
        }
    }
  
    /** cs */
    function $configure(this$static, encoder) {
        $SetDictionarySize_0(encoder, 1 << this$static.s);
        encoder._numFastBytes = this$static.f;
        $SetMatchFinder(encoder, this$static.m);
      
        /// lc is always 3
        /// lp is always 0
        /// pb is always 2
        encoder._numLiteralPosStateBits = 0;
        encoder._numLiteralContextBits = 3;
        encoder._posStateBits = 2;
        ///this$static._posStateMask = (1 << pb) - 1;
        encoder._posStateMask = 3;
    }
  
    function $init(this$static, input, output, length_0, mode) {
        var encoder, i;
        if (compare(length_0, N1_longLit) < 0)
            throw new Error("invalid length " + length_0);
        this$static.length_0 = length_0;
        encoder = $Encoder({});
        $configure(mode, encoder);
        encoder._writeEndMark = typeof LZMA.disableEndMark == "undefined";
        $WriteCoderProperties(encoder, output);
        for (i = 0; i < 64; i += 8)
            $write(output, lowBits_0(shr(length_0, i)) & 255);
        this$static.chunker = (encoder._needReleaseMFStream = 0 , (encoder._inStream = input , encoder._finished = 0 , $Create_2(encoder) , encoder._rangeEncoder.Stream = output , $Init_4(encoder) , $FillDistancesPrices(encoder) , $FillAlignPrices(encoder) , encoder._lenEncoder._tableSize = encoder._numFastBytes + 1 - 2 , $UpdateTables(encoder._lenEncoder, 1 << encoder._posStateBits) , encoder._repMatchLenEncoder._tableSize = encoder._numFastBytes + 1 - 2 , $UpdateTables(encoder._repMatchLenEncoder, 1 << encoder._posStateBits) , encoder.nowPos64 = P0_longLit , undefined) , $Chunker_0({}, encoder));
    }
  
    function $LZMAByteArrayCompressor(this$static, data, mode) {
        this$static.output = $ByteArrayOutputStream({});
        $init(this$static, $ByteArrayInputStream({}, data), this$static.output, fromInt(data.length), mode);
        return this$static;
    }
    /** ce */
  
    /** ds */
    function $init_0(this$static, input, output) {
        var decoder,
            hex_length = "",
            i,
            properties = [],
            r,
            tmp_length;
      
        for (i = 0; i < 5; ++i) {
            r = $read(input);
            if (r == -1)
                throw new Error("truncated input");
            properties[i] = r << 24 >> 24;
        }
      
        decoder = $Decoder({});
        if (!$SetDecoderProperties(decoder, properties)) {
            throw new Error("corrupted input");
        }
        for (i = 0; i < 64; i += 8) {
            r = $read(input);
            if (r == -1)
                throw new Error("truncated input");
            r = r.toString(16);
            if (r.length == 1) r = "0" + r;
            hex_length = r + "" + hex_length;
        }
      
        /// Was the length set in the header (if it was compressed from a stream, the length is all f"s).
        if (/^0+$|^f+$/i.test(hex_length)) {
            /// The length is unknown, so set to -1.
            this$static.length_0 = N1_longLit;
        } else {
            ///NOTE: If there is a problem with the decoder because of the length, you can always set the length to -1 (N1_longLit) which means unknown.
            tmp_length = parseInt(hex_length, 16);
            /// If the length is too long to handle, just set it to unknown.
            if (tmp_length > 4294967295) {
                this$static.length_0 = N1_longLit;
            } else {
                this$static.length_0 = fromInt(tmp_length);
            }
        }
      
        this$static.chunker = $CodeInChunks(decoder, input, output, this$static.length_0);
    }
  
    function $LZMAByteArrayDecompressor(this$static, data) {
        this$static.output = $ByteArrayOutputStream({});
        $init_0(this$static, $ByteArrayInputStream({}, data), this$static.output);
        return this$static;
    }
    /** de */
    /** cs */
    function $Create_4(this$static, keepSizeBefore, keepSizeAfter, keepSizeReserv) {
        var blockSize;
        this$static._keepSizeBefore = keepSizeBefore;
        this$static._keepSizeAfter = keepSizeAfter;
        blockSize = keepSizeBefore + keepSizeAfter + keepSizeReserv;
        if (this$static._bufferBase == null || this$static._blockSize != blockSize) {
            this$static._bufferBase = null;
            this$static._blockSize = blockSize;
            this$static._bufferBase = initDim(this$static._blockSize);
        }
        this$static._pointerToLastSafePosition = this$static._blockSize - keepSizeAfter;
    }
  
    function $GetIndexByte(this$static, index) {
        return this$static._bufferBase[this$static._bufferOffset + this$static._pos + index];
    }
  
    function $GetMatchLen(this$static, index, distance, limit) {
        var i, pby;
        if (this$static._streamEndWasReached) {
            if (this$static._pos + index + limit > this$static._streamPos) {
                limit = this$static._streamPos - (this$static._pos + index);
            }
        }
        ++distance;
        pby = this$static._bufferOffset + this$static._pos + index;
        for (i = 0; i < limit && this$static._bufferBase[pby + i] == this$static._bufferBase[pby + i - distance]; ++i) {
        }
        return i;
    }
  
    function $GetNumAvailableBytes(this$static) {
        return this$static._streamPos - this$static._pos;
    }
  
    function $MoveBlock(this$static) {
        var i, numBytes, offset;
        offset = this$static._bufferOffset + this$static._pos - this$static._keepSizeBefore;
        if (offset > 0) {
            --offset;
        }
        numBytes = this$static._bufferOffset + this$static._streamPos - offset;
        for (i = 0; i < numBytes; ++i) {
            this$static._bufferBase[i] = this$static._bufferBase[offset + i];
        }
        this$static._bufferOffset -= offset;
    }
  
    function $MovePos_1(this$static) {
        var pointerToPostion;
        ++this$static._pos;
        if (this$static._pos > this$static._posLimit) {
            pointerToPostion = this$static._bufferOffset + this$static._pos;
            if (pointerToPostion > this$static._pointerToLastSafePosition) {
                $MoveBlock(this$static);
            }
            $ReadBlock(this$static);
        }
    }
  
    function $ReadBlock(this$static) {
        var numReadBytes, pointerToPostion, size;
        if (this$static._streamEndWasReached)
            return;
        while (1) {
            size = -this$static._bufferOffset + this$static._blockSize - this$static._streamPos;
            if (!size)
                return;
            numReadBytes = $read_0(this$static._stream, this$static._bufferBase, this$static._bufferOffset + this$static._streamPos, size);
            if (numReadBytes == -1) {
                this$static._posLimit = this$static._streamPos;
                pointerToPostion = this$static._bufferOffset + this$static._posLimit;
                if (pointerToPostion > this$static._pointerToLastSafePosition) {
                    this$static._posLimit = this$static._pointerToLastSafePosition - this$static._bufferOffset;
                }
                this$static._streamEndWasReached = 1;
                return;
            }
            this$static._streamPos += numReadBytes;
            if (this$static._streamPos >= this$static._pos + this$static._keepSizeAfter) {
                this$static._posLimit = this$static._streamPos - this$static._keepSizeAfter;
            }
        }
    }
  
    function $ReduceOffsets(this$static, subValue) {
        this$static._bufferOffset += subValue;
        this$static._posLimit -= subValue;
        this$static._pos -= subValue;
        this$static._streamPos -= subValue;
    }
  
    var CrcTable = (function () {
        var i, j, r, CrcTable = [];
        for (i = 0; i < 256; ++i) {
            r = i;
            for (j = 0; j < 8; ++j)
            if ((r & 1) != 0) {
                r = r >>> 1 ^ -306674912;
            } else {
                r >>>= 1;
            }
            CrcTable[i] = r;
        }
        return CrcTable;
    }());
  
    function $Create_3(this$static, historySize, keepAddBufferBefore, matchMaxLen, keepAddBufferAfter) {
        var cyclicBufferSize, hs, windowReservSize;
        if (historySize < 1073741567) {
            this$static._cutValue = 16 + (matchMaxLen >> 1);
            windowReservSize = ~~((historySize + keepAddBufferBefore + matchMaxLen + keepAddBufferAfter) / 2) + 256;
            $Create_4(this$static, historySize + keepAddBufferBefore, matchMaxLen + keepAddBufferAfter, windowReservSize);
            this$static._matchMaxLen = matchMaxLen;
            cyclicBufferSize = historySize + 1;
            if (this$static._cyclicBufferSize != cyclicBufferSize) {
                this$static._son = initDim((this$static._cyclicBufferSize = cyclicBufferSize) * 2);
            }
  
            hs = 65536;
            if (this$static.HASH_ARRAY) {
                hs = historySize - 1;
                hs |= hs >> 1;
                hs |= hs >> 2;
                hs |= hs >> 4;
                hs |= hs >> 8;
                hs >>= 1;
                hs |= 65535;
                if (hs > 16777216)
                hs >>= 1;
                this$static._hashMask = hs;
                ++hs;
                hs += this$static.kFixHashSize;
            }
          
            if (hs != this$static._hashSizeSum) {
                this$static._hash = initDim(this$static._hashSizeSum = hs);
            }
        }
    }
  
    function $GetMatches(this$static, distances) {
        var count, cur, curMatch, curMatch2, curMatch3, cyclicPos, delta, hash2Value, hash3Value, hashValue, len, len0, len1, lenLimit, matchMinPos, maxLen, offset, pby1, ptr0, ptr1, temp;
        if (this$static._pos + this$static._matchMaxLen <= this$static._streamPos) {
            lenLimit = this$static._matchMaxLen;
        } else {
            lenLimit = this$static._streamPos - this$static._pos;
            if (lenLimit < this$static.kMinMatchCheck) {
                $MovePos_0(this$static);
                return 0;
            }
        }
        offset = 0;
        matchMinPos = this$static._pos > this$static._cyclicBufferSize?this$static._pos - this$static._cyclicBufferSize:0;
        cur = this$static._bufferOffset + this$static._pos;
        maxLen = 1;
        hash2Value = 0;
        hash3Value = 0;
        if (this$static.HASH_ARRAY) {
            temp = CrcTable[this$static._bufferBase[cur] & 255] ^ this$static._bufferBase[cur + 1] & 255;
            hash2Value = temp & 1023;
            temp ^= (this$static._bufferBase[cur + 2] & 255) << 8;
            hash3Value = temp & 65535;
            hashValue = (temp ^ CrcTable[this$static._bufferBase[cur + 3] & 255] << 5) & this$static._hashMask;
        } else {
            hashValue = this$static._bufferBase[cur] & 255 ^ (this$static._bufferBase[cur + 1] & 255) << 8;
        }

        curMatch = this$static._hash[this$static.kFixHashSize + hashValue] || 0;
        if (this$static.HASH_ARRAY) {
            curMatch2 = this$static._hash[hash2Value] || 0;
            curMatch3 = this$static._hash[1024 + hash3Value] || 0;
            this$static._hash[hash2Value] = this$static._pos;
            this$static._hash[1024 + hash3Value] = this$static._pos;
            if (curMatch2 > matchMinPos) {
                if (this$static._bufferBase[this$static._bufferOffset + curMatch2] == this$static._bufferBase[cur]) {
                    distances[offset++] = maxLen = 2;
                    distances[offset++] = this$static._pos - curMatch2 - 1;
                }
            }
            if (curMatch3 > matchMinPos) {
                if (this$static._bufferBase[this$static._bufferOffset + curMatch3] == this$static._bufferBase[cur]) {
                    if (curMatch3 == curMatch2) {
                        offset -= 2;
                    }
                    distances[offset++] = maxLen = 3;
                    distances[offset++] = this$static._pos - curMatch3 - 1;
                    curMatch2 = curMatch3;
                }
            }
            if (offset != 0 && curMatch2 == curMatch) {
                offset -= 2;
                maxLen = 1;
            }
        }
        this$static._hash[this$static.kFixHashSize + hashValue] = this$static._pos;
        ptr0 = (this$static._cyclicBufferPos << 1) + 1;
        ptr1 = this$static._cyclicBufferPos << 1;
        len0 = len1 = this$static.kNumHashDirectBytes;
        if (this$static.kNumHashDirectBytes != 0) {
            if (curMatch > matchMinPos) {
                if (this$static._bufferBase[this$static._bufferOffset + curMatch + this$static.kNumHashDirectBytes] != this$static._bufferBase[cur + this$static.kNumHashDirectBytes]) {
                    distances[offset++] = maxLen = this$static.kNumHashDirectBytes;
                    distances[offset++] = this$static._pos - curMatch - 1;
                }
            }
        }
        count = this$static._cutValue;
        while (1) {
            if (curMatch <= matchMinPos || count-- == 0) {
                this$static._son[ptr0] = this$static._son[ptr1] = 0;
                break;
            }
            delta = this$static._pos - curMatch;
            cyclicPos = (delta <= this$static._cyclicBufferPos?this$static._cyclicBufferPos - delta:this$static._cyclicBufferPos - delta + this$static._cyclicBufferSize) << 1;
            pby1 = this$static._bufferOffset + curMatch;
            len = len0 < len1?len0:len1;
            if (this$static._bufferBase[pby1 + len] == this$static._bufferBase[cur + len]) {
                while (++len != lenLimit) {
                    if (this$static._bufferBase[pby1 + len] != this$static._bufferBase[cur + len]) {
                        break;
                    }
                }
                if (maxLen < len) {
                    distances[offset++] = maxLen = len;
                    distances[offset++] = delta - 1;
                    if (len == lenLimit) {
                    this$static._son[ptr1] = this$static._son[cyclicPos];
                    this$static._son[ptr0] = this$static._son[cyclicPos + 1];
                    break;
                    }
                }
            }
            if ((this$static._bufferBase[pby1 + len] & 255) < (this$static._bufferBase[cur + len] & 255)) {
                this$static._son[ptr1] = curMatch;
                ptr1 = cyclicPos + 1;
                curMatch = this$static._son[ptr1];
                len1 = len;
            } else {
                this$static._son[ptr0] = curMatch;
                ptr0 = cyclicPos;
                curMatch = this$static._son[ptr0];
                len0 = len;
            }
        }
        $MovePos_0(this$static);
        return offset;
    }
  
    function $Init_5(this$static) {
        this$static._bufferOffset = 0;
        this$static._pos = 0;
        this$static._streamPos = 0;
        this$static._streamEndWasReached = 0;
        $ReadBlock(this$static);
        this$static._cyclicBufferPos = 0;
        $ReduceOffsets(this$static, -1);
    }
  
    function $MovePos_0(this$static) {
        var subValue;
        if (++this$static._cyclicBufferPos >= this$static._cyclicBufferSize) {
            this$static._cyclicBufferPos = 0;
        }
        $MovePos_1(this$static);
        if (this$static._pos == 1073741823) {
            subValue = this$static._pos - this$static._cyclicBufferSize;
            $NormalizeLinks(this$static._son, this$static._cyclicBufferSize * 2, subValue);
            $NormalizeLinks(this$static._hash, this$static._hashSizeSum, subValue);
            $ReduceOffsets(this$static, subValue);
        }
    }
  
    ///NOTE: This is only called after reading one whole gigabyte.
    function $NormalizeLinks(items, numItems, subValue) {
        var i, value;
        for (i = 0; i < numItems; ++i) {
            value = items[i] || 0;
            if (value <= subValue) {
                value = 0;
            } else {
                value -= subValue;
            }
            items[i] = value;
        }
    }
  
    function $SetType(this$static, numHashBytes) {
        this$static.HASH_ARRAY = numHashBytes > 2;
        if (this$static.HASH_ARRAY) {
            this$static.kNumHashDirectBytes = 0;
            this$static.kMinMatchCheck = 4;
            this$static.kFixHashSize = 66560;
        } else {
            this$static.kNumHashDirectBytes = 2;
            this$static.kMinMatchCheck = 3;
            this$static.kFixHashSize = 0;
        }
    }
  
    function $Skip(this$static, num) {
        var count, cur, curMatch, cyclicPos, delta, hash2Value, hash3Value, hashValue, len, len0, len1, lenLimit, matchMinPos, pby1, ptr0, ptr1, temp;
        do {
            if (this$static._pos + this$static._matchMaxLen <= this$static._streamPos) {
                lenLimit = this$static._matchMaxLen;
            } else {
                lenLimit = this$static._streamPos - this$static._pos;
                if (lenLimit < this$static.kMinMatchCheck) {
                    $MovePos_0(this$static);
                    continue;
                }
            }
            matchMinPos = this$static._pos > this$static._cyclicBufferSize?this$static._pos - this$static._cyclicBufferSize:0;
            cur = this$static._bufferOffset + this$static._pos;
            if (this$static.HASH_ARRAY) {
                temp = CrcTable[this$static._bufferBase[cur] & 255] ^ this$static._bufferBase[cur + 1] & 255;
                hash2Value = temp & 1023;
                this$static._hash[hash2Value] = this$static._pos;
                temp ^= (this$static._bufferBase[cur + 2] & 255) << 8;
                hash3Value = temp & 65535;
                this$static._hash[1024 + hash3Value] = this$static._pos;
                hashValue = (temp ^ CrcTable[this$static._bufferBase[cur + 3] & 255] << 5) & this$static._hashMask;
            } else {
                hashValue = this$static._bufferBase[cur] & 255 ^ (this$static._bufferBase[cur + 1] & 255) << 8;
            }
            curMatch = this$static._hash[this$static.kFixHashSize + hashValue];
            this$static._hash[this$static.kFixHashSize + hashValue] = this$static._pos;
            ptr0 = (this$static._cyclicBufferPos << 1) + 1;
            ptr1 = this$static._cyclicBufferPos << 1;
            len0 = len1 = this$static.kNumHashDirectBytes;
            count = this$static._cutValue;
            while (1) {
                if (curMatch <= matchMinPos || count-- == 0) {
                    this$static._son[ptr0] = this$static._son[ptr1] = 0;
                    break;
                }
                delta = this$static._pos - curMatch;
                cyclicPos = (delta <= this$static._cyclicBufferPos?this$static._cyclicBufferPos - delta:this$static._cyclicBufferPos - delta + this$static._cyclicBufferSize) << 1;
                pby1 = this$static._bufferOffset + curMatch;
                len = len0 < len1?len0:len1;
                if (this$static._bufferBase[pby1 + len] == this$static._bufferBase[cur + len]) {
                    while (++len != lenLimit) {
                        if (this$static._bufferBase[pby1 + len] != this$static._bufferBase[cur + len]) {
                            break;
                        }
                    }
                    if (len == lenLimit) {
                        this$static._son[ptr1] = this$static._son[cyclicPos];
                        this$static._son[ptr0] = this$static._son[cyclicPos + 1];
                        break;
                    }
                }
                if ((this$static._bufferBase[pby1 + len] & 255) < (this$static._bufferBase[cur + len] & 255)) {
                    this$static._son[ptr1] = curMatch;
                    ptr1 = cyclicPos + 1;
                    curMatch = this$static._son[ptr1];
                    len1 = len;
                } else {
                    this$static._son[ptr0] = curMatch;
                    ptr0 = cyclicPos;
                    curMatch = this$static._son[ptr0];
                    len0 = len;
                }
            }
            $MovePos_0(this$static);
        }
        while (--num != 0);
    }
  
    /** ce */
    /** ds */
    function $CopyBlock(this$static, distance, len) {
        var pos = this$static._pos - distance - 1;
        if (pos < 0) {
            pos += this$static._windowSize;
        }
        for (; len != 0; --len) {
            if (pos >= this$static._windowSize) {
                pos = 0;
            }
            this$static._buffer[this$static._pos++] = this$static._buffer[pos++];
            if (this$static._pos >= this$static._windowSize) {
                $Flush_0(this$static);
            }
        }
    }
  
    function $Create_5(this$static, windowSize) {
        if (this$static._buffer == null || this$static._windowSize != windowSize) {
            this$static._buffer = initDim(windowSize);
        }
        this$static._windowSize = windowSize;
        this$static._pos = 0;
        this$static._streamPos = 0;
    }
  
    function $Flush_0(this$static) {
        var size = this$static._pos - this$static._streamPos;
        if (!size) {
            return;
        }
        $write_0(this$static._stream, this$static._buffer, this$static._streamPos, size);
        if (this$static._pos >= this$static._windowSize) {
            this$static._pos = 0;
        }
        this$static._streamPos = this$static._pos;
    }
  
    function $GetByte(this$static, distance) {
        var pos = this$static._pos - distance - 1;
        if (pos < 0) {
            pos += this$static._windowSize;
        }
        return this$static._buffer[pos];
    }
  
    function $PutByte(this$static, b) {
        this$static._buffer[this$static._pos++] = b;
        if (this$static._pos >= this$static._windowSize) {
            $Flush_0(this$static);
        }
    }
  
    function $ReleaseStream(this$static) {
        $Flush_0(this$static);
        this$static._stream = null;
    }
    /** de */
  
    function GetLenToPosState(len) {
        len -= 2;
        if (len < 4) {
            return len;
        }
        return 3;
    }
  
    function StateUpdateChar(index) {
        if (index < 4) {
            return 0;
        }
        if (index < 10) {
            return index - 3;
        }
        return index - 6;
    }
  
    /** cs */
    function $Chunker_0(this$static, encoder) {
        this$static.encoder = encoder;
        this$static.decoder = null;
        this$static.alive = 1;
        return this$static;
    }
    /** ce */
    /** ds */
    function $Chunker(this$static, decoder) {
        this$static.decoder = decoder;
        this$static.encoder = null;
        this$static.alive = 1;
        return this$static;
    }
    /** de */
  
    function $processChunk(this$static) {
        if (!this$static.alive) {
            throw new Error("bad state");
        }
      
        if (this$static.encoder) {
            /// do:throw new Error("No encoding");
            /** cs */
            $processEncoderChunk(this$static);
            /** ce */
        } else {
            /// co:throw new Error("No decoding");
            /** ds */
            $processDecoderChunk(this$static);
            /** de */
        }
        return this$static.alive;
    }
  
    /** ds */
    function $processDecoderChunk(this$static) {
        var result = $CodeOneChunk(this$static.decoder);
        if (result == -1) {
            throw new Error("corrupted input");
        }
        this$static.inBytesProcessed = N1_longLit;
        this$static.outBytesProcessed = this$static.decoder.nowPos64;
        if (result || compare(this$static.decoder.outSize, P0_longLit) >= 0 && compare(this$static.decoder.nowPos64, this$static.decoder.outSize) >= 0) {
            $Flush_0(this$static.decoder.m_OutWindow);
            $ReleaseStream(this$static.decoder.m_OutWindow);
            this$static.decoder.m_RangeDecoder.Stream = null;
            this$static.alive = 0;
        }
    }
    /** de */
    /** cs */
    function $processEncoderChunk(this$static) {
        $CodeOneBlock(this$static.encoder, this$static.encoder.processedInSize, this$static.encoder.processedOutSize, this$static.encoder.finished);
        this$static.inBytesProcessed = this$static.encoder.processedInSize[0];
        if (this$static.encoder.finished[0]) {
            $ReleaseStreams(this$static.encoder);
            this$static.alive = 0;
        }
    }
    /** ce */
  
    /** ds */
    function $CodeInChunks(this$static, inStream, outStream, outSize) {
        this$static.m_RangeDecoder.Stream = inStream;
        $ReleaseStream(this$static.m_OutWindow);
        this$static.m_OutWindow._stream = outStream;
        $Init_1(this$static);
        this$static.state = 0;
        this$static.rep0 = 0;
        this$static.rep1 = 0;
        this$static.rep2 = 0;
        this$static.rep3 = 0;
        this$static.outSize = outSize;
        this$static.nowPos64 = P0_longLit;
        this$static.prevByte = 0;
        return $Chunker({}, this$static);
    }
  
    function $CodeOneChunk(this$static) {
        var decoder2, distance, len, numDirectBits, posSlot, posState;
        posState = lowBits_0(this$static.nowPos64) & this$static.m_PosStateMask;
        if (!$DecodeBit(this$static.m_RangeDecoder, this$static.m_IsMatchDecoders, (this$static.state << 4) + posState)) {
            decoder2 = $GetDecoder(this$static.m_LiteralDecoder, lowBits_0(this$static.nowPos64), this$static.prevByte);
            if (this$static.state < 7) {
                this$static.prevByte = $DecodeNormal(decoder2, this$static.m_RangeDecoder);
            } else {
                this$static.prevByte = $DecodeWithMatchByte(decoder2, this$static.m_RangeDecoder, $GetByte(this$static.m_OutWindow, this$static.rep0));
            }
            $PutByte(this$static.m_OutWindow, this$static.prevByte);
            this$static.state = StateUpdateChar(this$static.state);
            this$static.nowPos64 = add(this$static.nowPos64, P1_longLit);
        } else {
            if ($DecodeBit(this$static.m_RangeDecoder, this$static.m_IsRepDecoders, this$static.state)) {
                len = 0;
                if (!$DecodeBit(this$static.m_RangeDecoder, this$static.m_IsRepG0Decoders, this$static.state)) {
                    if (!$DecodeBit(this$static.m_RangeDecoder, this$static.m_IsRep0LongDecoders, (this$static.state << 4) + posState)) {
                        this$static.state = this$static.state < 7?9:11;
                        len = 1;
                    }
                } else {
                    if (!$DecodeBit(this$static.m_RangeDecoder, this$static.m_IsRepG1Decoders, this$static.state)) {
                        distance = this$static.rep1;
                    } else {
                        if (!$DecodeBit(this$static.m_RangeDecoder, this$static.m_IsRepG2Decoders, this$static.state)) {
                            distance = this$static.rep2;
                        } else {
                            distance = this$static.rep3;
                            this$static.rep3 = this$static.rep2;
                        }
                        this$static.rep2 = this$static.rep1;
                    }
                    this$static.rep1 = this$static.rep0;
                    this$static.rep0 = distance;
                }
                if (!len) {
                    len = $Decode(this$static.m_RepLenDecoder, this$static.m_RangeDecoder, posState) + 2;
                    this$static.state = this$static.state < 7?8:11;
                }
            } else {
                this$static.rep3 = this$static.rep2;
                this$static.rep2 = this$static.rep1;
                this$static.rep1 = this$static.rep0;
                len = 2 + $Decode(this$static.m_LenDecoder, this$static.m_RangeDecoder, posState);
                this$static.state = this$static.state < 7?7:10;
                posSlot = $Decode_0(this$static.m_PosSlotDecoder[GetLenToPosState(len)], this$static.m_RangeDecoder);
                if (posSlot >= 4) {
                    numDirectBits = (posSlot >> 1) - 1;
                    this$static.rep0 = (2 | posSlot & 1) << numDirectBits;
                    if (posSlot < 14) {
                        this$static.rep0 += ReverseDecode(this$static.m_PosDecoders, this$static.rep0 - posSlot - 1, this$static.m_RangeDecoder, numDirectBits);
                    } else {
                        this$static.rep0 += $DecodeDirectBits(this$static.m_RangeDecoder, numDirectBits - 4) << 4;
                        this$static.rep0 += $ReverseDecode(this$static.m_PosAlignDecoder, this$static.m_RangeDecoder);
                        if (this$static.rep0 < 0) {
                            if (this$static.rep0 == -1) {
                                return 1;
                            }
                            return -1;
                        }
                    }
                } else 
                    this$static.rep0 = posSlot;
            }
            if (compare(fromInt(this$static.rep0), this$static.nowPos64) >= 0 || this$static.rep0 >= this$static.m_DictionarySizeCheck) {
                return -1;
            }
            $CopyBlock(this$static.m_OutWindow, this$static.rep0, len);
            this$static.nowPos64 = add(this$static.nowPos64, fromInt(len));
            this$static.prevByte = $GetByte(this$static.m_OutWindow, 0);
        }
        return 0;
    }
  
    function $Decoder(this$static) {
        this$static.m_OutWindow = {};
        this$static.m_RangeDecoder = {};
        this$static.m_IsMatchDecoders = initDim(192);
        this$static.m_IsRepDecoders = initDim(12);
        this$static.m_IsRepG0Decoders = initDim(12);
        this$static.m_IsRepG1Decoders = initDim(12);
        this$static.m_IsRepG2Decoders = initDim(12);
        this$static.m_IsRep0LongDecoders = initDim(192);
        this$static.m_PosSlotDecoder = initDim(4);
        this$static.m_PosDecoders = initDim(114);
        this$static.m_PosAlignDecoder = $BitTreeDecoder({}, 4);
        this$static.m_LenDecoder = $Decoder$LenDecoder({});
        this$static.m_RepLenDecoder = $Decoder$LenDecoder({});
        this$static.m_LiteralDecoder = {};
        for (var i = 0; i < 4; ++i) {
            this$static.m_PosSlotDecoder[i] = $BitTreeDecoder({}, 6);
        }
        return this$static;
    }
  
    function $Init_1(this$static) {
        this$static.m_OutWindow._streamPos = 0;
        this$static.m_OutWindow._pos = 0;
        InitBitModels(this$static.m_IsMatchDecoders);
        InitBitModels(this$static.m_IsRep0LongDecoders);
        InitBitModels(this$static.m_IsRepDecoders);
        InitBitModels(this$static.m_IsRepG0Decoders);
        InitBitModels(this$static.m_IsRepG1Decoders);
        InitBitModels(this$static.m_IsRepG2Decoders);
        InitBitModels(this$static.m_PosDecoders);
        $Init_0(this$static.m_LiteralDecoder);
        for (var i = 0; i < 4; ++i) {
            InitBitModels(this$static.m_PosSlotDecoder[i].Models);
        }
        $Init(this$static.m_LenDecoder);
        $Init(this$static.m_RepLenDecoder);
        InitBitModels(this$static.m_PosAlignDecoder.Models);
        $Init_8(this$static.m_RangeDecoder);
    }
  
    function $SetDecoderProperties(this$static, properties) {
        var dictionarySize, i, lc, lp, pb, remainder, val;
        if (properties.length < 5)
            return 0;
        val = properties[0] & 255;
        lc = val % 9;
        remainder = ~~(val / 9);
        lp = remainder % 5;
        pb = ~~(remainder / 5);
        dictionarySize = 0;
        for (i = 0; i < 4; ++i) {
            dictionarySize += (properties[1 + i] & 255) << i * 8;
        }
        ///NOTE: If the input is bad, it might call for an insanely large dictionary size, which would crash the script.
        if (dictionarySize > 99999999 || !$SetLcLpPb(this$static, lc, lp, pb)) {
            return 0;
        }
        return $SetDictionarySize(this$static, dictionarySize);
    }
  
    function $SetDictionarySize(this$static, dictionarySize) {
        if (dictionarySize < 0) {
            return 0;
        }
        if (this$static.m_DictionarySize != dictionarySize) {
            this$static.m_DictionarySize = dictionarySize;
            this$static.m_DictionarySizeCheck = Math.max(this$static.m_DictionarySize, 1);
            $Create_5(this$static.m_OutWindow, Math.max(this$static.m_DictionarySizeCheck, 4096));
        }
        return 1;
    }
  
    function $SetLcLpPb(this$static, lc, lp, pb) {
        if (lc > 8 || lp > 4 || pb > 4) {
            return 0;
        }
        $Create_0(this$static.m_LiteralDecoder, lp, lc);
        var numPosStates = 1 << pb;
        $Create(this$static.m_LenDecoder, numPosStates);
        $Create(this$static.m_RepLenDecoder, numPosStates);
        this$static.m_PosStateMask = numPosStates - 1;
        return 1;
    }
  
    function $Create(this$static, numPosStates) {
        for (; this$static.m_NumPosStates < numPosStates; ++this$static.m_NumPosStates) {
            this$static.m_LowCoder[this$static.m_NumPosStates] = $BitTreeDecoder({}, 3);
            this$static.m_MidCoder[this$static.m_NumPosStates] = $BitTreeDecoder({}, 3);
        }
    }
  
    function $Decode(this$static, rangeDecoder, posState) {
        if (!$DecodeBit(rangeDecoder, this$static.m_Choice, 0)) {
            return $Decode_0(this$static.m_LowCoder[posState], rangeDecoder);
        }
        var symbol = 8;
        if (!$DecodeBit(rangeDecoder, this$static.m_Choice, 1)) {
            symbol += $Decode_0(this$static.m_MidCoder[posState], rangeDecoder);
        } else {
            symbol += 8 + $Decode_0(this$static.m_HighCoder, rangeDecoder);
        }
        return symbol;
    }
  
    function $Decoder$LenDecoder(this$static) {
        this$static.m_Choice = initDim(2);
        this$static.m_LowCoder = initDim(16);
        this$static.m_MidCoder = initDim(16);
        this$static.m_HighCoder = $BitTreeDecoder({}, 8);
        this$static.m_NumPosStates = 0;
        return this$static;
    }
  
    function $Init(this$static) {
        InitBitModels(this$static.m_Choice);
        for (var posState = 0; posState < this$static.m_NumPosStates; ++posState) {
            InitBitModels(this$static.m_LowCoder[posState].Models);
            InitBitModels(this$static.m_MidCoder[posState].Models);
        }
        InitBitModels(this$static.m_HighCoder.Models);
    }
  
  
    function $Create_0(this$static, numPosBits, numPrevBits) {
        var i, numStates;
        if (this$static.m_Coders != null && this$static.m_NumPrevBits == numPrevBits && this$static.m_NumPosBits == numPosBits)
            return;
        this$static.m_NumPosBits = numPosBits;
        this$static.m_PosMask = (1 << numPosBits) - 1;
        this$static.m_NumPrevBits = numPrevBits;
        numStates = 1 << this$static.m_NumPrevBits + this$static.m_NumPosBits;
        this$static.m_Coders = initDim(numStates);
        for (i = 0; i < numStates; ++i)
            this$static.m_Coders[i] = $Decoder$LiteralDecoder$Decoder2({});
    }
  
    function $GetDecoder(this$static, pos, prevByte) {
        return this$static.m_Coders[((pos & this$static.m_PosMask) << this$static.m_NumPrevBits) + ((prevByte & 255) >>> 8 - this$static.m_NumPrevBits)];
    }
  
    function $Init_0(this$static) {
        var i, numStates;
        numStates = 1 << this$static.m_NumPrevBits + this$static.m_NumPosBits;
        for (i = 0; i < numStates; ++i) {
            InitBitModels(this$static.m_Coders[i].m_Decoders);
        }
    }
  
  
    function $DecodeNormal(this$static, rangeDecoder) {
        var symbol = 1;
        do {
            symbol = symbol << 1 | $DecodeBit(rangeDecoder, this$static.m_Decoders, symbol);
        } while (symbol < 256);
        return symbol << 24 >> 24;
    }
  
    function $DecodeWithMatchByte(this$static, rangeDecoder, matchByte) {
        var bit, matchBit, symbol = 1;
        do {
            matchBit = matchByte >> 7 & 1;
            matchByte <<= 1;
            bit = $DecodeBit(rangeDecoder, this$static.m_Decoders, (1 + matchBit << 8) + symbol);
            symbol = symbol << 1 | bit;
            if (matchBit != bit) {
                while (symbol < 256) {
                    symbol = symbol << 1 | $DecodeBit(rangeDecoder, this$static.m_Decoders, symbol);
                }
            break;
            }
        } while (symbol < 256);
        return symbol << 24 >> 24;
    }
  
    function $Decoder$LiteralDecoder$Decoder2(this$static) {
        this$static.m_Decoders = initDim(768);
        return this$static;
    }
  
    /** de */
    /** cs */
    var g_FastPos = (function () {
        var j, k, slotFast, c = 2, g_FastPos = [0, 1];
        for (slotFast = 2; slotFast < 22; ++slotFast) {
            k = 1 << (slotFast >> 1) - 1;
            for (j = 0; j < k; ++j , ++c)
                g_FastPos[c] = slotFast << 24 >> 24;
        }
        return g_FastPos;
    }());
  
    function $Backward(this$static, cur) {
        var backCur, backMem, posMem, posPrev;
        this$static._optimumEndIndex = cur;
        posMem = this$static._optimum[cur].PosPrev;
        backMem = this$static._optimum[cur].BackPrev;
        do {
            if (this$static._optimum[cur].Prev1IsChar) {
                $MakeAsChar(this$static._optimum[posMem]);
                this$static._optimum[posMem].PosPrev = posMem - 1;
                if (this$static._optimum[cur].Prev2) {
                    this$static._optimum[posMem - 1].Prev1IsChar = 0;
                    this$static._optimum[posMem - 1].PosPrev = this$static._optimum[cur].PosPrev2;
                    this$static._optimum[posMem - 1].BackPrev = this$static._optimum[cur].BackPrev2;
                }
            }
            posPrev = posMem;
            backCur = backMem;
            backMem = this$static._optimum[posPrev].BackPrev;
            posMem = this$static._optimum[posPrev].PosPrev;
            this$static._optimum[posPrev].BackPrev = backCur;
            this$static._optimum[posPrev].PosPrev = cur;
            cur = posPrev;
        } while (cur > 0);
        this$static.backRes = this$static._optimum[0].BackPrev;
        this$static._optimumCurrentIndex = this$static._optimum[0].PosPrev;
        return this$static._optimumCurrentIndex;
    }
  
    function $BaseInit(this$static) {
        this$static._state = 0;
        this$static._previousByte = 0;
        for (var i = 0; i < 4; ++i) {
            this$static._repDistances[i] = 0;
        }
    }
  
    function $CodeOneBlock(this$static, inSize, outSize, finished) {
        var baseVal, complexState, curByte, distance, footerBits, i, len, lenToPosState, matchByte, pos, posReduced, posSlot, posState, progressPosValuePrev, subCoder;
        inSize[0] = P0_longLit;
        outSize[0] = P0_longLit;
        finished[0] = 1;
        if (this$static._inStream) {
            this$static._matchFinder._stream = this$static._inStream;
            $Init_5(this$static._matchFinder);
            this$static._needReleaseMFStream = 1;
            this$static._inStream = null;
        }
        if (this$static._finished) {
            return;
        }
        this$static._finished = 1;
        progressPosValuePrev = this$static.nowPos64;
        if (eq(this$static.nowPos64, P0_longLit)) {
            if (!$GetNumAvailableBytes(this$static._matchFinder)) {
                $Flush(this$static, lowBits_0(this$static.nowPos64));
                return;
            }
            $ReadMatchDistances(this$static);
            posState = lowBits_0(this$static.nowPos64) & this$static._posStateMask;
            $Encode_3(this$static._rangeEncoder, this$static._isMatch, (this$static._state << 4) + posState, 0);
            this$static._state = StateUpdateChar(this$static._state);
            curByte = $GetIndexByte(this$static._matchFinder, -this$static._additionalOffset);
            $Encode_1($GetSubCoder(this$static._literalEncoder, lowBits_0(this$static.nowPos64), this$static._previousByte), this$static._rangeEncoder, curByte);
            this$static._previousByte = curByte;
            --this$static._additionalOffset;
            this$static.nowPos64 = add(this$static.nowPos64, P1_longLit);
        }
        if (!$GetNumAvailableBytes(this$static._matchFinder)) {
            $Flush(this$static, lowBits_0(this$static.nowPos64));
            return;
        }
        while (1) {
            len = $GetOptimum(this$static, lowBits_0(this$static.nowPos64));
            pos = this$static.backRes;
            posState = lowBits_0(this$static.nowPos64) & this$static._posStateMask;
            complexState = (this$static._state << 4) + posState;
            if (len == 1 && pos == -1) {
                $Encode_3(this$static._rangeEncoder, this$static._isMatch, complexState, 0);
                curByte = $GetIndexByte(this$static._matchFinder, -this$static._additionalOffset);
                subCoder = $GetSubCoder(this$static._literalEncoder, lowBits_0(this$static.nowPos64), this$static._previousByte);
                if (this$static._state < 7) {
                    $Encode_1(subCoder, this$static._rangeEncoder, curByte);
                } else {
                    matchByte = $GetIndexByte(this$static._matchFinder, -this$static._repDistances[0] - 1 - this$static._additionalOffset);
                    $EncodeMatched(subCoder, this$static._rangeEncoder, matchByte, curByte);
                }
                this$static._previousByte = curByte;
                this$static._state = StateUpdateChar(this$static._state);
            } else {
                $Encode_3(this$static._rangeEncoder, this$static._isMatch, complexState, 1);
                if (pos < 4) {
                    $Encode_3(this$static._rangeEncoder, this$static._isRep, this$static._state, 1);
                    if (!pos) {
                        $Encode_3(this$static._rangeEncoder, this$static._isRepG0, this$static._state, 0);
                        if (len == 1) {
                            $Encode_3(this$static._rangeEncoder, this$static._isRep0Long, complexState, 0);
                        } else {
                            $Encode_3(this$static._rangeEncoder, this$static._isRep0Long, complexState, 1);
                        }
                    } else {
                        $Encode_3(this$static._rangeEncoder, this$static._isRepG0, this$static._state, 1);
                        if (pos == 1) {
                            $Encode_3(this$static._rangeEncoder, this$static._isRepG1, this$static._state, 0);
                        } else {
                            $Encode_3(this$static._rangeEncoder, this$static._isRepG1, this$static._state, 1);
                            $Encode_3(this$static._rangeEncoder, this$static._isRepG2, this$static._state, pos - 2);
                        }
                    }
                    if (len == 1) {
                        this$static._state = this$static._state < 7?9:11;
                    } else {
                        $Encode_0(this$static._repMatchLenEncoder, this$static._rangeEncoder, len - 2, posState);
                        this$static._state = this$static._state < 7?8:11;
                    }
                    distance = this$static._repDistances[pos];
                    if (pos != 0) {
                        for (i = pos; i >= 1; --i) {
                            this$static._repDistances[i] = this$static._repDistances[i - 1];
                        }
                        this$static._repDistances[0] = distance;
                    }
                } else {
                    $Encode_3(this$static._rangeEncoder, this$static._isRep, this$static._state, 0);
                    this$static._state = this$static._state < 7?7:10;
                    $Encode_0(this$static._lenEncoder, this$static._rangeEncoder, len - 2, posState);
                    pos -= 4;
                    posSlot = GetPosSlot(pos);
                    lenToPosState = GetLenToPosState(len);
                    $Encode_2(this$static._posSlotEncoder[lenToPosState], this$static._rangeEncoder, posSlot);
                    if (posSlot >= 4) {
                        footerBits = (posSlot >> 1) - 1;
                        baseVal = (2 | posSlot & 1) << footerBits;
                        posReduced = pos - baseVal;
                        if (posSlot < 14) {
                            ReverseEncode(this$static._posEncoders, baseVal - posSlot - 1, this$static._rangeEncoder, footerBits, posReduced);
                        } else {
                            $EncodeDirectBits(this$static._rangeEncoder, posReduced >> 4, footerBits - 4);
                            $ReverseEncode(this$static._posAlignEncoder, this$static._rangeEncoder, posReduced & 15);
                            ++this$static._alignPriceCount;
                        }
                    }
                    distance = pos;
                    for (i = 3; i >= 1; --i) {
                        this$static._repDistances[i] = this$static._repDistances[i - 1];
                    }
                    this$static._repDistances[0] = distance;
                    ++this$static._matchPriceCount;
                }
                this$static._previousByte = $GetIndexByte(this$static._matchFinder, len - 1 - this$static._additionalOffset);
            }
            this$static._additionalOffset -= len;
            this$static.nowPos64 = add(this$static.nowPos64, fromInt(len));
            if (!this$static._additionalOffset) {
                if (this$static._matchPriceCount >= 128) {
                    $FillDistancesPrices(this$static);
                }
                if (this$static._alignPriceCount >= 16) {
                    $FillAlignPrices(this$static);
                }
                inSize[0] = this$static.nowPos64;
                outSize[0] = $GetProcessedSizeAdd(this$static._rangeEncoder);
                if (!$GetNumAvailableBytes(this$static._matchFinder)) {
                    $Flush(this$static, lowBits_0(this$static.nowPos64));
                    return;
                }
                if (compare(sub(this$static.nowPos64, progressPosValuePrev), [4096, 0]) >= 0) {
                    this$static._finished = 0;
                    finished[0] = 0;
                    return;
                }
            }
        }
    }
  
    function $Create_2(this$static) {
        var bt, numHashBytes;
        if (!this$static._matchFinder) {
            bt = {};
            numHashBytes = 4;
            if (!this$static._matchFinderType) {
                numHashBytes = 2;
            }
            $SetType(bt, numHashBytes);
            this$static._matchFinder = bt;
        }
        $Create_1(this$static._literalEncoder, this$static._numLiteralPosStateBits, this$static._numLiteralContextBits);
        if (this$static._dictionarySize == this$static._dictionarySizePrev && this$static._numFastBytesPrev == this$static._numFastBytes) {
            return;
        }
        $Create_3(this$static._matchFinder, this$static._dictionarySize, 4096, this$static._numFastBytes, 274);
        this$static._dictionarySizePrev = this$static._dictionarySize;
        this$static._numFastBytesPrev = this$static._numFastBytes;
    }
  
    function $Encoder(this$static) {
        var i;
        this$static._repDistances = initDim(4);
        this$static._optimum = [];
        this$static._rangeEncoder = {};
        this$static._isMatch = initDim(192);
        this$static._isRep = initDim(12);
        this$static._isRepG0 = initDim(12);
        this$static._isRepG1 = initDim(12);
        this$static._isRepG2 = initDim(12);
        this$static._isRep0Long = initDim(192);
        this$static._posSlotEncoder = [];
        this$static._posEncoders = initDim(114);
        this$static._posAlignEncoder = $BitTreeEncoder({}, 4);
        this$static._lenEncoder = $Encoder$LenPriceTableEncoder({});
        this$static._repMatchLenEncoder = $Encoder$LenPriceTableEncoder({});
        this$static._literalEncoder = {};
        this$static._matchDistances = [];
        this$static._posSlotPrices = [];
        this$static._distancesPrices = [];
        this$static._alignPrices = initDim(16);
        this$static.reps = initDim(4);
        this$static.repLens = initDim(4);
        this$static.processedInSize = [P0_longLit];
        this$static.processedOutSize = [P0_longLit];
        this$static.finished = [0];
        this$static.properties = initDim(5);
        this$static.tempPrices = initDim(128);
        this$static._longestMatchLength = 0;
        this$static._matchFinderType = 1;
        this$static._numDistancePairs = 0;
        this$static._numFastBytesPrev = -1;
        this$static.backRes = 0;
        for (i = 0; i < 4096; ++i) {
            this$static._optimum[i] = {};
        }
        for (i = 0; i < 4; ++i) {
            this$static._posSlotEncoder[i] = $BitTreeEncoder({}, 6);
        }
        return this$static;
    }
  
    function $FillAlignPrices(this$static) {
        for (var i = 0; i < 16; ++i) {
            this$static._alignPrices[i] = $ReverseGetPrice(this$static._posAlignEncoder, i);
        }
        this$static._alignPriceCount = 0;
    }
  
    function $FillDistancesPrices(this$static) {
        var baseVal, encoder, footerBits, i, lenToPosState, posSlot, st, st2;
        for (i = 4; i < 128; ++i) {
            posSlot = GetPosSlot(i);
            footerBits = (posSlot >> 1) - 1;
            baseVal = (2 | posSlot & 1) << footerBits;
            this$static.tempPrices[i] = ReverseGetPrice(this$static._posEncoders, baseVal - posSlot - 1, footerBits, i - baseVal);
        }
        for (lenToPosState = 0; lenToPosState < 4; ++lenToPosState) {
            encoder = this$static._posSlotEncoder[lenToPosState];
            st = lenToPosState << 6;
            for (posSlot = 0; posSlot < this$static._distTableSize; ++posSlot) {
                this$static._posSlotPrices[st + posSlot] = $GetPrice_1(encoder, posSlot);
            }
            for (posSlot = 14; posSlot < this$static._distTableSize; ++posSlot) {
                this$static._posSlotPrices[st + posSlot] += (posSlot >> 1) - 1 - 4 << 6;
            }
            st2 = lenToPosState * 128;
            for (i = 0; i < 4; ++i) {
                this$static._distancesPrices[st2 + i] = this$static._posSlotPrices[st + i];
            }
            for (; i < 128; ++i) {
                this$static._distancesPrices[st2 + i] = this$static._posSlotPrices[st + GetPosSlot(i)] + this$static.tempPrices[i];
            }
        }
        this$static._matchPriceCount = 0;
    }
  
    function $Flush(this$static, nowPos) {
        $ReleaseMFStream(this$static);
        $WriteEndMarker(this$static, nowPos & this$static._posStateMask);
        for (var i = 0; i < 5; ++i) {
            $ShiftLow(this$static._rangeEncoder);
        }
    }
  
    function $GetOptimum(this$static, position) {
        var cur, curAnd1Price, curAndLenCharPrice, curAndLenPrice, curBack, curPrice, currentByte, distance, i, len, lenEnd, lenMain, lenRes, lenTest, lenTest2, lenTestTemp, matchByte, matchPrice, newLen, nextIsChar, nextMatchPrice, nextOptimum, nextRepMatchPrice, normalMatchPrice, numAvailableBytes, numAvailableBytesFull, numDistancePairs, offs, offset, opt, optimum, pos, posPrev, posState, posStateNext, price_4, repIndex, repLen, repMatchPrice, repMaxIndex, shortRepPrice, startLen, state, state2, t, price, price_0, price_1, price_2, price_3;
        if (this$static._optimumEndIndex != this$static._optimumCurrentIndex) {
            lenRes = this$static._optimum[this$static._optimumCurrentIndex].PosPrev - this$static._optimumCurrentIndex;
            this$static.backRes = this$static._optimum[this$static._optimumCurrentIndex].BackPrev;
            this$static._optimumCurrentIndex = this$static._optimum[this$static._optimumCurrentIndex].PosPrev;
            return lenRes;
        }
        this$static._optimumCurrentIndex = this$static._optimumEndIndex = 0;
        if (this$static._longestMatchWasFound) {
            lenMain = this$static._longestMatchLength;
            this$static._longestMatchWasFound = 0;
        } else {
            lenMain = $ReadMatchDistances(this$static);
        }
        numDistancePairs = this$static._numDistancePairs;
        numAvailableBytes = $GetNumAvailableBytes(this$static._matchFinder) + 1;
        if (numAvailableBytes < 2) {
            this$static.backRes = -1;
            return 1;
        }
        if (numAvailableBytes > 273) {
            numAvailableBytes = 273;
        }
        repMaxIndex = 0;
        for (i = 0; i < 4; ++i) {
            this$static.reps[i] = this$static._repDistances[i];
            this$static.repLens[i] = $GetMatchLen(this$static._matchFinder, -1, this$static.reps[i], 273);
            if (this$static.repLens[i] > this$static.repLens[repMaxIndex]) {
                repMaxIndex = i;
            }
        }
        if (this$static.repLens[repMaxIndex] >= this$static._numFastBytes) {
            this$static.backRes = repMaxIndex;
            lenRes = this$static.repLens[repMaxIndex];
            $MovePos(this$static, lenRes - 1);
            return lenRes;
        }
        if (lenMain >= this$static._numFastBytes) {
            this$static.backRes = this$static._matchDistances[numDistancePairs - 1] + 4;
            $MovePos(this$static, lenMain - 1);
            return lenMain;
        }
        currentByte = $GetIndexByte(this$static._matchFinder, -1);
        matchByte = $GetIndexByte(this$static._matchFinder, -this$static._repDistances[0] - 1 - 1);
        if (lenMain < 2 && currentByte != matchByte && this$static.repLens[repMaxIndex] < 2) {
            this$static.backRes = -1;
            return 1;
        }
        this$static._optimum[0].State = this$static._state;
        posState = position & this$static._posStateMask;
        this$static._optimum[1].Price = ProbPrices[this$static._isMatch[(this$static._state << 4) + posState] >>> 2] + $GetPrice_0($GetSubCoder(this$static._literalEncoder, position, this$static._previousByte), this$static._state >= 7, matchByte, currentByte);
        $MakeAsChar(this$static._optimum[1]);
        matchPrice = ProbPrices[2048 - this$static._isMatch[(this$static._state << 4) + posState] >>> 2];
        repMatchPrice = matchPrice + ProbPrices[2048 - this$static._isRep[this$static._state] >>> 2];
        if (matchByte == currentByte) {
            shortRepPrice = repMatchPrice + $GetRepLen1Price(this$static, this$static._state, posState);
            if (shortRepPrice < this$static._optimum[1].Price) {
                this$static._optimum[1].Price = shortRepPrice;
                $MakeAsShortRep(this$static._optimum[1]);
            }
        }
        lenEnd = lenMain >= this$static.repLens[repMaxIndex]?lenMain:this$static.repLens[repMaxIndex];
        if (lenEnd < 2) {
            this$static.backRes = this$static._optimum[1].BackPrev;
            return 1;
        }
        this$static._optimum[1].PosPrev = 0;
        this$static._optimum[0].Backs0 = this$static.reps[0];
        this$static._optimum[0].Backs1 = this$static.reps[1];
        this$static._optimum[0].Backs2 = this$static.reps[2];
        this$static._optimum[0].Backs3 = this$static.reps[3];
        len = lenEnd;
        do {
            this$static._optimum[len--].Price = 268435455;
        } while (len >= 2);
        for (i = 0; i < 4; ++i) {
            repLen = this$static.repLens[i];
            if (repLen < 2) {
                continue;
            }
            price_4 = repMatchPrice + $GetPureRepPrice(this$static, i, this$static._state, posState);
            do {
                curAndLenPrice = price_4 + $GetPrice(this$static._repMatchLenEncoder, repLen - 2, posState);
                optimum = this$static._optimum[repLen];
                if (curAndLenPrice < optimum.Price) {
                    optimum.Price = curAndLenPrice;
                    optimum.PosPrev = 0;
                    optimum.BackPrev = i;
                    optimum.Prev1IsChar = 0;
                }
            } while (--repLen >= 2);
        }
        normalMatchPrice = matchPrice + ProbPrices[this$static._isRep[this$static._state] >>> 2];
        len = this$static.repLens[0] >= 2?this$static.repLens[0] + 1:2;
        if (len <= lenMain) {
            offs = 0;
            while (len > this$static._matchDistances[offs]) {
                offs += 2;
            }
            for (;; ++len) {
                distance = this$static._matchDistances[offs + 1];
                curAndLenPrice = normalMatchPrice + $GetPosLenPrice(this$static, distance, len, posState);
                optimum = this$static._optimum[len];
                if (curAndLenPrice < optimum.Price) {
                    optimum.Price = curAndLenPrice;
                    optimum.PosPrev = 0;
                    optimum.BackPrev = distance + 4;
                    optimum.Prev1IsChar = 0;
                }
                if (len == this$static._matchDistances[offs]) {
                    offs += 2;
                    if (offs == numDistancePairs) {
                        break;
                    }
                }
            }
        }
        cur = 0;
        while (1) {
            ++cur;
            if (cur == lenEnd) {
                return $Backward(this$static, cur);
            }
            newLen = $ReadMatchDistances(this$static);
            numDistancePairs = this$static._numDistancePairs;
            if (newLen >= this$static._numFastBytes) {
                this$static._longestMatchLength = newLen;
                this$static._longestMatchWasFound = 1;
                return $Backward(this$static, cur);
            }
            ++position;
            posPrev = this$static._optimum[cur].PosPrev;
            if (this$static._optimum[cur].Prev1IsChar) {
                --posPrev;
                if (this$static._optimum[cur].Prev2) {
                    state = this$static._optimum[this$static._optimum[cur].PosPrev2].State;
                    if (this$static._optimum[cur].BackPrev2 < 4) {
                        state = (state < 7) ? 8 : 11;
                    } else {
                        state = (state < 7) ? 7 : 10;
                    }
                } else {
                    state = this$static._optimum[posPrev].State;
                }
                state = StateUpdateChar(state);
            } else {
                state = this$static._optimum[posPrev].State;
            }
            if (posPrev == cur - 1) {
                if (!this$static._optimum[cur].BackPrev) {
                    state = state < 7?9:11;
                } else {
                    state = StateUpdateChar(state);
                }
            } else {
                if (this$static._optimum[cur].Prev1IsChar && this$static._optimum[cur].Prev2) {
                    posPrev = this$static._optimum[cur].PosPrev2;
                    pos = this$static._optimum[cur].BackPrev2;
                    state = state < 7?8:11;
                } else {
                    pos = this$static._optimum[cur].BackPrev;
                    if (pos < 4) {
                        state = state < 7?8:11;
                    } else {
                        state = state < 7?7:10;
                    }
                }
                opt = this$static._optimum[posPrev];
                if (pos < 4) {
                    if (!pos) {
                        this$static.reps[0] = opt.Backs0;
                        this$static.reps[1] = opt.Backs1;
                        this$static.reps[2] = opt.Backs2;
                        this$static.reps[3] = opt.Backs3;
                    } else if (pos == 1) {
                        this$static.reps[0] = opt.Backs1;
                        this$static.reps[1] = opt.Backs0;
                        this$static.reps[2] = opt.Backs2;
                        this$static.reps[3] = opt.Backs3;
                    } else if (pos == 2) {
                        this$static.reps[0] = opt.Backs2;
                        this$static.reps[1] = opt.Backs0;
                        this$static.reps[2] = opt.Backs1;
                        this$static.reps[3] = opt.Backs3;
                    } else {
                        this$static.reps[0] = opt.Backs3;
                        this$static.reps[1] = opt.Backs0;
                        this$static.reps[2] = opt.Backs1;
                        this$static.reps[3] = opt.Backs2;
                    }
                } else {
                    this$static.reps[0] = pos - 4;
                    this$static.reps[1] = opt.Backs0;
                    this$static.reps[2] = opt.Backs1;
                    this$static.reps[3] = opt.Backs2;
                }
            }
            this$static._optimum[cur].State = state;
            this$static._optimum[cur].Backs0 = this$static.reps[0];
            this$static._optimum[cur].Backs1 = this$static.reps[1];
            this$static._optimum[cur].Backs2 = this$static.reps[2];
            this$static._optimum[cur].Backs3 = this$static.reps[3];
            curPrice = this$static._optimum[cur].Price;
            currentByte = $GetIndexByte(this$static._matchFinder, -1);
            matchByte = $GetIndexByte(this$static._matchFinder, -this$static.reps[0] - 1 - 1);
            posState = position & this$static._posStateMask;
            curAnd1Price = curPrice + ProbPrices[this$static._isMatch[(state << 4) + posState] >>> 2] + $GetPrice_0($GetSubCoder(this$static._literalEncoder, position, $GetIndexByte(this$static._matchFinder, -2)), state >= 7, matchByte, currentByte);
            nextOptimum = this$static._optimum[cur + 1];
            nextIsChar = 0;
            if (curAnd1Price < nextOptimum.Price) {
                nextOptimum.Price = curAnd1Price;
                nextOptimum.PosPrev = cur;
                nextOptimum.BackPrev = -1;
                nextOptimum.Prev1IsChar = 0;
                nextIsChar = 1;
            }
            matchPrice = curPrice + ProbPrices[2048 - this$static._isMatch[(state << 4) + posState] >>> 2];
            repMatchPrice = matchPrice + ProbPrices[2048 - this$static._isRep[state] >>> 2];
            if (matchByte == currentByte && !(nextOptimum.PosPrev < cur && !nextOptimum.BackPrev)) {
                shortRepPrice = repMatchPrice + (ProbPrices[this$static._isRepG0[state] >>> 2] + ProbPrices[this$static._isRep0Long[(state << 4) + posState] >>> 2]);
                if (shortRepPrice <= nextOptimum.Price) {
                    nextOptimum.Price = shortRepPrice;
                    nextOptimum.PosPrev = cur;
                    nextOptimum.BackPrev = 0;
                    nextOptimum.Prev1IsChar = 0;
                    nextIsChar = 1;
                }
            }
            numAvailableBytesFull = $GetNumAvailableBytes(this$static._matchFinder) + 1;
            numAvailableBytesFull = 4095 - cur < numAvailableBytesFull?4095 - cur:numAvailableBytesFull;
            numAvailableBytes = numAvailableBytesFull;
            if (numAvailableBytes < 2) {
                continue;
            }
            if (numAvailableBytes > this$static._numFastBytes) {
                numAvailableBytes = this$static._numFastBytes;
            }
            if (!nextIsChar && matchByte != currentByte) {
                t = Math.min(numAvailableBytesFull - 1, this$static._numFastBytes);
                lenTest2 = $GetMatchLen(this$static._matchFinder, 0, this$static.reps[0], t);
                if (lenTest2 >= 2) {
                    state2 = StateUpdateChar(state);
                    posStateNext = position + 1 & this$static._posStateMask;
                    nextRepMatchPrice = curAnd1Price + ProbPrices[2048 - this$static._isMatch[(state2 << 4) + posStateNext] >>> 2] + ProbPrices[2048 - this$static._isRep[state2] >>> 2];
                    offset = cur + 1 + lenTest2;
                    while (lenEnd < offset) {
                        this$static._optimum[++lenEnd].Price = 268435455;
                    }
                    curAndLenPrice = nextRepMatchPrice + (price = $GetPrice(this$static._repMatchLenEncoder, lenTest2 - 2, posStateNext) , price + $GetPureRepPrice(this$static, 0, state2, posStateNext));
                    optimum = this$static._optimum[offset];
                    if (curAndLenPrice < optimum.Price) {
                        optimum.Price = curAndLenPrice;
                        optimum.PosPrev = cur + 1;
                        optimum.BackPrev = 0;
                        optimum.Prev1IsChar = 1;
                        optimum.Prev2 = 0;
                    }
                }
            }
            startLen = 2;
            for (repIndex = 0; repIndex < 4; ++repIndex) {
                lenTest = $GetMatchLen(this$static._matchFinder, -1, this$static.reps[repIndex], numAvailableBytes);
                if (lenTest < 2) {
                    continue;
                }
                lenTestTemp = lenTest;
                do {
                    while (lenEnd < cur + lenTest) {
                        this$static._optimum[++lenEnd].Price = 268435455;
                    }
                    curAndLenPrice = repMatchPrice + (price_0 = $GetPrice(this$static._repMatchLenEncoder, lenTest - 2, posState) , price_0 + $GetPureRepPrice(this$static, repIndex, state, posState));
                    optimum = this$static._optimum[cur + lenTest];
                    if (curAndLenPrice < optimum.Price) {
                        optimum.Price = curAndLenPrice;
                        optimum.PosPrev = cur;
                        optimum.BackPrev = repIndex;
                        optimum.Prev1IsChar = 0;
                    }
                } while (--lenTest >= 2);
                lenTest = lenTestTemp;
                if (!repIndex) {
                    startLen = lenTest + 1;
                }
                if (lenTest < numAvailableBytesFull) {
                    t = Math.min(numAvailableBytesFull - 1 - lenTest, this$static._numFastBytes);
                    lenTest2 = $GetMatchLen(this$static._matchFinder, lenTest, this$static.reps[repIndex], t);
                    if (lenTest2 >= 2) {
                        state2 = state < 7?8:11;
                        posStateNext = position + lenTest & this$static._posStateMask;
                        curAndLenCharPrice = repMatchPrice + (price_1 = $GetPrice(this$static._repMatchLenEncoder, lenTest - 2, posState) , price_1 + $GetPureRepPrice(this$static, repIndex, state, posState)) + ProbPrices[this$static._isMatch[(state2 << 4) + posStateNext] >>> 2] + $GetPrice_0($GetSubCoder(this$static._literalEncoder, position + lenTest, $GetIndexByte(this$static._matchFinder, lenTest - 1 - 1)), 1, $GetIndexByte(this$static._matchFinder, lenTest - 1 - (this$static.reps[repIndex] + 1)), $GetIndexByte(this$static._matchFinder, lenTest - 1));
                        state2 = StateUpdateChar(state2);
                        posStateNext = position + lenTest + 1 & this$static._posStateMask;
                        nextMatchPrice = curAndLenCharPrice + ProbPrices[2048 - this$static._isMatch[(state2 << 4) + posStateNext] >>> 2];
                        nextRepMatchPrice = nextMatchPrice + ProbPrices[2048 - this$static._isRep[state2] >>> 2];
                        offset = lenTest + 1 + lenTest2;
                        while (lenEnd < cur + offset) {
                            this$static._optimum[++lenEnd].Price = 268435455;
                        }
                        curAndLenPrice = nextRepMatchPrice + (price_2 = $GetPrice(this$static._repMatchLenEncoder, lenTest2 - 2, posStateNext) , price_2 + $GetPureRepPrice(this$static, 0, state2, posStateNext));
                        optimum = this$static._optimum[cur + offset];
                        if (curAndLenPrice < optimum.Price) {
                            optimum.Price = curAndLenPrice;
                            optimum.PosPrev = cur + lenTest + 1;
                            optimum.BackPrev = 0;
                            optimum.Prev1IsChar = 1;
                            optimum.Prev2 = 1;
                            optimum.PosPrev2 = cur;
                            optimum.BackPrev2 = repIndex;
                        }
                    }
                }
            }
            if (newLen > numAvailableBytes) {
                newLen = numAvailableBytes;
                for (numDistancePairs = 0; newLen > this$static._matchDistances[numDistancePairs]; numDistancePairs += 2) {}
                this$static._matchDistances[numDistancePairs] = newLen;
                numDistancePairs += 2;
            }
            if (newLen >= startLen) {
            normalMatchPrice = matchPrice + ProbPrices[this$static._isRep[state] >>> 2];
            while (lenEnd < cur + newLen) {
                this$static._optimum[++lenEnd].Price = 268435455;
            }
            offs = 0;
            while (startLen > this$static._matchDistances[offs]) {
                offs += 2;
            }
            for (lenTest = startLen;; ++lenTest) {
                curBack = this$static._matchDistances[offs + 1];
                curAndLenPrice = normalMatchPrice + $GetPosLenPrice(this$static, curBack, lenTest, posState);
                optimum = this$static._optimum[cur + lenTest];
                if (curAndLenPrice < optimum.Price) {
                    optimum.Price = curAndLenPrice;
                    optimum.PosPrev = cur;
                    optimum.BackPrev = curBack + 4;
                    optimum.Prev1IsChar = 0;
                }
                if (lenTest == this$static._matchDistances[offs]) {
                    if (lenTest < numAvailableBytesFull) {
                        t = Math.min(numAvailableBytesFull - 1 - lenTest, this$static._numFastBytes);
                        lenTest2 = $GetMatchLen(this$static._matchFinder, lenTest, curBack, t);
                        if (lenTest2 >= 2) {
                            state2 = state < 7?7:10;
                            posStateNext = position + lenTest & this$static._posStateMask;
                            curAndLenCharPrice = curAndLenPrice + ProbPrices[this$static._isMatch[(state2 << 4) + posStateNext] >>> 2] + $GetPrice_0($GetSubCoder(this$static._literalEncoder, position + lenTest, $GetIndexByte(this$static._matchFinder, lenTest - 1 - 1)), 1, $GetIndexByte(this$static._matchFinder, lenTest - (curBack + 1) - 1), $GetIndexByte(this$static._matchFinder, lenTest - 1));
                            state2 = StateUpdateChar(state2);
                            posStateNext = position + lenTest + 1 & this$static._posStateMask;
                            nextMatchPrice = curAndLenCharPrice + ProbPrices[2048 - this$static._isMatch[(state2 << 4) + posStateNext] >>> 2];
                            nextRepMatchPrice = nextMatchPrice + ProbPrices[2048 - this$static._isRep[state2] >>> 2];
                            offset = lenTest + 1 + lenTest2;
                            while (lenEnd < cur + offset) {
                                this$static._optimum[++lenEnd].Price = 268435455;
                            }
                            curAndLenPrice = nextRepMatchPrice + (price_3 = $GetPrice(this$static._repMatchLenEncoder, lenTest2 - 2, posStateNext) , price_3 + $GetPureRepPrice(this$static, 0, state2, posStateNext));
                            optimum = this$static._optimum[cur + offset];
                            if (curAndLenPrice < optimum.Price) {
                                optimum.Price = curAndLenPrice;
                                optimum.PosPrev = cur + lenTest + 1;
                                optimum.BackPrev = 0;
                                optimum.Prev1IsChar = 1;
                                optimum.Prev2 = 1;
                                optimum.PosPrev2 = cur;
                                optimum.BackPrev2 = curBack + 4;
                            }
                        }
                    }
                    offs += 2;
                    if (offs == numDistancePairs)
                        break;
                    }
                }
            }
        }
    }
  
    function $GetPosLenPrice(this$static, pos, len, posState) {
        var price, lenToPosState = GetLenToPosState(len);
        if (pos < 128) {
            price = this$static._distancesPrices[lenToPosState * 128 + pos];
        } else {
            price = this$static._posSlotPrices[(lenToPosState << 6) + GetPosSlot2(pos)] + this$static._alignPrices[pos & 15];
        }
        return price + $GetPrice(this$static._lenEncoder, len - 2, posState);
    }
  
    function $GetPureRepPrice(this$static, repIndex, state, posState) {
        var price;
        if (!repIndex) {
            price = ProbPrices[this$static._isRepG0[state] >>> 2];
            price += ProbPrices[2048 - this$static._isRep0Long[(state << 4) + posState] >>> 2];
        } else {
            price = ProbPrices[2048 - this$static._isRepG0[state] >>> 2];
            if (repIndex == 1) {
                price += ProbPrices[this$static._isRepG1[state] >>> 2];
            } else {
                price += ProbPrices[2048 - this$static._isRepG1[state] >>> 2];
                price += GetPrice(this$static._isRepG2[state], repIndex - 2);
            }
        }
        return price;
    }
  
    function $GetRepLen1Price(this$static, state, posState) {
        return ProbPrices[this$static._isRepG0[state] >>> 2] + ProbPrices[this$static._isRep0Long[(state << 4) + posState] >>> 2];
    }
  
    function $Init_4(this$static) {
        $BaseInit(this$static);
        $Init_9(this$static._rangeEncoder);
        InitBitModels(this$static._isMatch);
        InitBitModels(this$static._isRep0Long);
        InitBitModels(this$static._isRep);
        InitBitModels(this$static._isRepG0);
        InitBitModels(this$static._isRepG1);
        InitBitModels(this$static._isRepG2);
        InitBitModels(this$static._posEncoders);
        $Init_3(this$static._literalEncoder);
        for (var i = 0; i < 4; ++i) {
            InitBitModels(this$static._posSlotEncoder[i].Models);
        }
        $Init_2(this$static._lenEncoder, 1 << this$static._posStateBits);
        $Init_2(this$static._repMatchLenEncoder, 1 << this$static._posStateBits);
        InitBitModels(this$static._posAlignEncoder.Models);
        this$static._longestMatchWasFound = 0;
        this$static._optimumEndIndex = 0;
        this$static._optimumCurrentIndex = 0;
        this$static._additionalOffset = 0;
    }
  
    function $MovePos(this$static, num) {
        if (num > 0) {
            $Skip(this$static._matchFinder, num);
            this$static._additionalOffset += num;
        }
    }
  
    function $ReadMatchDistances(this$static) {
        var lenRes = 0;
        this$static._numDistancePairs = $GetMatches(this$static._matchFinder, this$static._matchDistances);
        if (this$static._numDistancePairs > 0) {
            lenRes = this$static._matchDistances[this$static._numDistancePairs - 2];
            if (lenRes == this$static._numFastBytes)
            lenRes += $GetMatchLen(this$static._matchFinder, lenRes - 1, this$static._matchDistances[this$static._numDistancePairs - 1], 273 - lenRes);
        }
        ++this$static._additionalOffset;
        return lenRes;
    }
  
    function $ReleaseMFStream(this$static) {
        if (this$static._matchFinder && this$static._needReleaseMFStream) {
            this$static._matchFinder._stream = null;
            this$static._needReleaseMFStream = 0;
        }
    }
  
    function $ReleaseStreams(this$static) {
        $ReleaseMFStream(this$static);
        this$static._rangeEncoder.Stream = null;
    }
  
    function $SetDictionarySize_0(this$static, dictionarySize) {
        this$static._dictionarySize = dictionarySize;
        for (var dicLogSize = 0; dictionarySize > 1 << dicLogSize; ++dicLogSize) {}
        this$static._distTableSize = dicLogSize * 2;
    }
  
    function $SetMatchFinder(this$static, matchFinderIndex) {
        var matchFinderIndexPrev = this$static._matchFinderType;
        this$static._matchFinderType = matchFinderIndex;
        if (this$static._matchFinder && matchFinderIndexPrev != this$static._matchFinderType) {
            this$static._dictionarySizePrev = -1;
            this$static._matchFinder = null;
        }
    }
  
    function $WriteCoderProperties(this$static, outStream) {
        this$static.properties[0] = (this$static._posStateBits * 5 + this$static._numLiteralPosStateBits) * 9 + this$static._numLiteralContextBits << 24 >> 24;
        for (var i = 0; i < 4; ++i) {
            this$static.properties[1 + i] = this$static._dictionarySize >> 8 * i << 24 >> 24;
        }
        $write_0(outStream, this$static.properties, 0, 5);
    }
  
    function $WriteEndMarker(this$static, posState) {
        if (!this$static._writeEndMark) {
            return;
        }
        $Encode_3(this$static._rangeEncoder, this$static._isMatch, (this$static._state << 4) + posState, 1);
        $Encode_3(this$static._rangeEncoder, this$static._isRep, this$static._state, 0);
        this$static._state = this$static._state < 7?7:10;
        $Encode_0(this$static._lenEncoder, this$static._rangeEncoder, 0, posState);
        var lenToPosState = GetLenToPosState(2);
        $Encode_2(this$static._posSlotEncoder[lenToPosState], this$static._rangeEncoder, 63);
        $EncodeDirectBits(this$static._rangeEncoder, 67108863, 26);
        $ReverseEncode(this$static._posAlignEncoder, this$static._rangeEncoder, 15);
    }
  
    function GetPosSlot(pos) {
        if (pos < 2048) {
            return g_FastPos[pos];
        }
        if (pos < 2097152) {
            return g_FastPos[pos >> 10] + 20;
        }
        return g_FastPos[pos >> 20] + 40;
    }
  
    function GetPosSlot2(pos) {
        if (pos < 131072) {
            return g_FastPos[pos >> 6] + 12;
        }
        if (pos < 134217728) {
            return g_FastPos[pos >> 16] + 32;
        }
        return g_FastPos[pos >> 26] + 52;
    }
  
    function $Encode(this$static, rangeEncoder, symbol, posState) {
        if (symbol < 8) {
            $Encode_3(rangeEncoder, this$static._choice, 0, 0);
            $Encode_2(this$static._lowCoder[posState], rangeEncoder, symbol);
        } else {
            symbol -= 8;
            $Encode_3(rangeEncoder, this$static._choice, 0, 1);
            if (symbol < 8) {
                $Encode_3(rangeEncoder, this$static._choice, 1, 0);
                $Encode_2(this$static._midCoder[posState], rangeEncoder, symbol);
            } else {
                $Encode_3(rangeEncoder, this$static._choice, 1, 1);
                $Encode_2(this$static._highCoder, rangeEncoder, symbol - 8);
            }
        }
    }
  
    function $Encoder$LenEncoder(this$static) {
        this$static._choice = initDim(2);
        this$static._lowCoder = initDim(16);
        this$static._midCoder = initDim(16);
        this$static._highCoder = $BitTreeEncoder({}, 8);
        for (var posState = 0; posState < 16; ++posState) {
            this$static._lowCoder[posState] = $BitTreeEncoder({}, 3);
            this$static._midCoder[posState] = $BitTreeEncoder({}, 3);
        }
        return this$static;
    }
  
    function $Init_2(this$static, numPosStates) {
        InitBitModels(this$static._choice);
        for (var posState = 0; posState < numPosStates; ++posState) {
            InitBitModels(this$static._lowCoder[posState].Models);
            InitBitModels(this$static._midCoder[posState].Models);
        }
        InitBitModels(this$static._highCoder.Models);
    }
  
    function $SetPrices(this$static, posState, numSymbols, prices, st) {
        var a0, a1, b0, b1, i;
        a0 = ProbPrices[this$static._choice[0] >>> 2];
        a1 = ProbPrices[2048 - this$static._choice[0] >>> 2];
        b0 = a1 + ProbPrices[this$static._choice[1] >>> 2];
        b1 = a1 + ProbPrices[2048 - this$static._choice[1] >>> 2];
        i = 0;
        for (i = 0; i < 8; ++i) {
            if (i >= numSymbols)
            return;
            prices[st + i] = a0 + $GetPrice_1(this$static._lowCoder[posState], i);
        }
        for (; i < 16; ++i) {
            if (i >= numSymbols)
            return;
            prices[st + i] = b0 + $GetPrice_1(this$static._midCoder[posState], i - 8);
        }
        for (; i < numSymbols; ++i) {
            prices[st + i] = b1 + $GetPrice_1(this$static._highCoder, i - 8 - 8);
        }
    }
  
    function $Encode_0(this$static, rangeEncoder, symbol, posState) {
        $Encode(this$static, rangeEncoder, symbol, posState);
        if (--this$static._counters[posState] == 0) {
            $SetPrices(this$static, posState, this$static._tableSize, this$static._prices, posState * 272);
            this$static._counters[posState] = this$static._tableSize;
        }
    }
  
    function $Encoder$LenPriceTableEncoder(this$static) {
        $Encoder$LenEncoder(this$static);
        this$static._prices = [];
        this$static._counters = [];
        return this$static;
    }
  
    function $GetPrice(this$static, symbol, posState) {
        return this$static._prices[posState * 272 + symbol];
    }
  
    function $UpdateTables(this$static, numPosStates) {
        for (var posState = 0; posState < numPosStates; ++posState) {
            $SetPrices(this$static, posState, this$static._tableSize, this$static._prices, posState * 272);
            this$static._counters[posState] = this$static._tableSize;
        }
    }
  
    function $Create_1(this$static, numPosBits, numPrevBits) {
        var i, numStates;
        if (this$static.m_Coders != null && this$static.m_NumPrevBits == numPrevBits && this$static.m_NumPosBits == numPosBits) {
            return;
        }
        this$static.m_NumPosBits = numPosBits;
        this$static.m_PosMask = (1 << numPosBits) - 1;
        this$static.m_NumPrevBits = numPrevBits;
        numStates = 1 << this$static.m_NumPrevBits + this$static.m_NumPosBits;
        this$static.m_Coders = initDim(numStates);
        for (i = 0; i < numStates; ++i) {
            this$static.m_Coders[i] = $Encoder$LiteralEncoder$Encoder2({});
        }
    }
  
    function $GetSubCoder(this$static, pos, prevByte) {
        return this$static.m_Coders[((pos & this$static.m_PosMask) << this$static.m_NumPrevBits) + ((prevByte & 255) >>> 8 - this$static.m_NumPrevBits)];
    }
  
    function $Init_3(this$static) {
        var i, numStates = 1 << this$static.m_NumPrevBits + this$static.m_NumPosBits;
        for (i = 0; i < numStates; ++i) {
            InitBitModels(this$static.m_Coders[i].m_Encoders);
        }
    }
  
    function $Encode_1(this$static, rangeEncoder, symbol) {
        var bit, i, context = 1;
        for (i = 7; i >= 0; --i) {
            bit = symbol >> i & 1;
            $Encode_3(rangeEncoder, this$static.m_Encoders, context, bit);
            context = context << 1 | bit;
        }
    }
  
    function $EncodeMatched(this$static, rangeEncoder, matchByte, symbol) {
        var bit, i, matchBit, state, same = 1, context = 1;
        for (i = 7; i >= 0; --i) {
            bit = symbol >> i & 1;
            state = context;
            if (same) {
                matchBit = matchByte >> i & 1;
                state += 1 + matchBit << 8;
                same = matchBit == bit;
            }
            $Encode_3(rangeEncoder, this$static.m_Encoders, state, bit);
            context = context << 1 | bit;
        }
    }
  
    function $Encoder$LiteralEncoder$Encoder2(this$static) {
        this$static.m_Encoders = initDim(768);
        return this$static;
    }
  
    function $GetPrice_0(this$static, matchMode, matchByte, symbol) {
        var bit, context = 1, i = 7, matchBit, price = 0;
        if (matchMode) {
            for (; i >= 0; --i) {
                matchBit = matchByte >> i & 1;
                bit = symbol >> i & 1;
                price += GetPrice(this$static.m_Encoders[(1 + matchBit << 8) + context], bit);
                context = context << 1 | bit;
                if (matchBit != bit) {
                    --i;
                    break;
                }
            }
        }
        for (; i >= 0; --i) {
            bit = symbol >> i & 1;
            price += GetPrice(this$static.m_Encoders[context], bit);
            context = context << 1 | bit;
        }
        return price;
    }
  
    function $MakeAsChar(this$static) {
        this$static.BackPrev = -1;
        this$static.Prev1IsChar = 0;
    }
  
    function $MakeAsShortRep(this$static) {
        this$static.BackPrev = 0;
        this$static.Prev1IsChar = 0;
    }
    /** ce */
    /** ds */
    function $BitTreeDecoder(this$static, numBitLevels) {
        this$static.NumBitLevels = numBitLevels;
        this$static.Models = initDim(1 << numBitLevels);
        return this$static;
    }
  
    function $Decode_0(this$static, rangeDecoder) {
        var bitIndex, m = 1;
        for (bitIndex = this$static.NumBitLevels; bitIndex != 0; --bitIndex) {
            m = (m << 1) + $DecodeBit(rangeDecoder, this$static.Models, m);
        }
        return m - (1 << this$static.NumBitLevels);
    }
  
    function $ReverseDecode(this$static, rangeDecoder) {
        var bit, bitIndex, m = 1, symbol = 0;
        for (bitIndex = 0; bitIndex < this$static.NumBitLevels; ++bitIndex) {
            bit = $DecodeBit(rangeDecoder, this$static.Models, m);
            m <<= 1;
            m += bit;
            symbol |= bit << bitIndex;
        }
        return symbol;
    }
  
    function ReverseDecode(Models, startIndex, rangeDecoder, NumBitLevels) {
        var bit, bitIndex, m = 1, symbol = 0;
        for (bitIndex = 0; bitIndex < NumBitLevels; ++bitIndex) {
            bit = $DecodeBit(rangeDecoder, Models, startIndex + m);
            m <<= 1;
            m += bit;
            symbol |= bit << bitIndex;
        }
        return symbol;
    }
    /** de */
    /** cs */
    function $BitTreeEncoder(this$static, numBitLevels) {
        this$static.NumBitLevels = numBitLevels;
        this$static.Models = initDim(1 << numBitLevels);
        return this$static;
    }
  
    function $Encode_2(this$static, rangeEncoder, symbol) {
        var bit, bitIndex, m = 1;
        for (bitIndex = this$static.NumBitLevels; bitIndex != 0;) {
            --bitIndex;
            bit = symbol >>> bitIndex & 1;
            $Encode_3(rangeEncoder, this$static.Models, m, bit);
            m = m << 1 | bit;
        }
    }
  
    function $GetPrice_1(this$static, symbol) {
        var bit, bitIndex, m = 1, price = 0;
        for (bitIndex = this$static.NumBitLevels; bitIndex != 0;) {
            --bitIndex;
            bit = symbol >>> bitIndex & 1;
            price += GetPrice(this$static.Models[m], bit);
            m = (m << 1) + bit;
        }
        return price;
    }
  
    function $ReverseEncode(this$static, rangeEncoder, symbol) {
        var bit, i, m = 1;
        for (i = 0; i < this$static.NumBitLevels; ++i) {
            bit = symbol & 1;
            $Encode_3(rangeEncoder, this$static.Models, m, bit);
            m = m << 1 | bit;
            symbol >>= 1;
        }
    }
  
    function $ReverseGetPrice(this$static, symbol) {
        var bit, i, m = 1, price = 0;
        for (i = this$static.NumBitLevels; i != 0; --i) {
            bit = symbol & 1;
            symbol >>>= 1;
            price += GetPrice(this$static.Models[m], bit);
            m = m << 1 | bit;
        }
        return price;
    }
  
    function ReverseEncode(Models, startIndex, rangeEncoder, NumBitLevels, symbol) {
        var bit, i, m = 1;
        for (i = 0; i < NumBitLevels; ++i) {
            bit = symbol & 1;
            $Encode_3(rangeEncoder, Models, startIndex + m, bit);
            m = m << 1 | bit;
            symbol >>= 1;
        }
    }
  
    function ReverseGetPrice(Models, startIndex, NumBitLevels, symbol) {
        var bit, i, m = 1, price = 0;
        for (i = NumBitLevels; i != 0; --i) {
            bit = symbol & 1;
            symbol >>>= 1;
            price += ProbPrices[((Models[startIndex + m] - bit ^ -bit) & 2047) >>> 2];
            m = m << 1 | bit;
        }
        return price;
    }
    /** ce */
    /** ds */
    function $DecodeBit(this$static, probs, index) {
        var newBound, prob = probs[index];
        newBound = (this$static.Range >>> 11) * prob;
        if ((this$static.Code ^ -2147483648) < (newBound ^ -2147483648)) {
            this$static.Range = newBound;
            probs[index] = prob + (2048 - prob >>> 5) << 16 >> 16;
            if (!(this$static.Range & -16777216)) {
                this$static.Code = this$static.Code << 8 | $read(this$static.Stream);
                this$static.Range <<= 8;
            }
            return 0;
        } else {
            this$static.Range -= newBound;
            this$static.Code -= newBound;
            probs[index] = prob - (prob >>> 5) << 16 >> 16;
            if (!(this$static.Range & -16777216)) {
                this$static.Code = this$static.Code << 8 | $read(this$static.Stream);
                this$static.Range <<= 8;
            }
            return 1;
        }
    }
  
    function $DecodeDirectBits(this$static, numTotalBits) {
        var i, t, result = 0;
        for (i = numTotalBits; i != 0; --i) {
            this$static.Range >>>= 1;
            t = this$static.Code - this$static.Range >>> 31;
            this$static.Code -= this$static.Range & t - 1;
            result = result << 1 | 1 - t;
            if (!(this$static.Range & -16777216)) {
                this$static.Code = this$static.Code << 8 | $read(this$static.Stream);
                this$static.Range <<= 8;
            }
        }
        return result;
    }
  
    function $Init_8(this$static) {
        this$static.Code = 0;
        this$static.Range = -1;
        for (var i = 0; i < 5; ++i) {
            this$static.Code = this$static.Code << 8 | $read(this$static.Stream);
        }
    }
    /** de */
  
    function InitBitModels(probs) {
        for (var i = probs.length - 1; i >= 0; --i) {
            probs[i] = 1024;
        }
    }
    /** cs */
    var ProbPrices = (function () {
        var end, i, j, start, ProbPrices = [];
        for (i = 8; i >= 0; --i) {
            start = 1 << 9 - i - 1;
            end = 1 << 9 - i;
            for (j = start; j < end; ++j) {
                ProbPrices[j] = (i << 6) + (end - j << 6 >>> 9 - i - 1);
            }
        }
        return ProbPrices;
    }());
  
    function $Encode_3(this$static, probs, index, symbol) {
        var newBound, prob = probs[index];
        newBound = (this$static.Range >>> 11) * prob;
        if (!symbol) {
            this$static.Range = newBound;
            probs[index] = prob + (2048 - prob >>> 5) << 16 >> 16;
        } else {
            this$static.Low = add(this$static.Low, and(fromInt(newBound), [4294967295, 0]));
            this$static.Range -= newBound;
            probs[index] = prob - (prob >>> 5) << 16 >> 16;
        }
        if (!(this$static.Range & -16777216)) {
            this$static.Range <<= 8;
            $ShiftLow(this$static);
        }
    }
  
    function $EncodeDirectBits(this$static, v, numTotalBits) {
        for (var i = numTotalBits - 1; i >= 0; --i) {
            this$static.Range >>>= 1;
            if ((v >>> i & 1) == 1) {
                this$static.Low = add(this$static.Low, fromInt(this$static.Range));
            }
            if (!(this$static.Range & -16777216)) {
                this$static.Range <<= 8;
                $ShiftLow(this$static);
            }
        }
    }
  
    function $GetProcessedSizeAdd(this$static) {
        return add(add(fromInt(this$static._cacheSize), this$static._position), [4, 0]);
    }
  
    function $Init_9(this$static) {
        this$static._position = P0_longLit;
        this$static.Low = P0_longLit;
        this$static.Range = -1;
        this$static._cacheSize = 1;
        this$static._cache = 0;
    }
  
    function $ShiftLow(this$static) {
        var temp, LowHi = lowBits_0(shru(this$static.Low, 32));
        if (LowHi != 0 || compare(this$static.Low, [4278190080, 0]) < 0) {
            this$static._position = add(this$static._position, fromInt(this$static._cacheSize));
            temp = this$static._cache;
            do {
                $write(this$static.Stream, temp + LowHi);
                temp = 255;
            } while (--this$static._cacheSize != 0);
            this$static._cache = lowBits_0(this$static.Low) >>> 24;
        }
        ++this$static._cacheSize;
        this$static.Low = shl(and(this$static.Low, [16777215, 0]), 8);
    }
  
    function GetPrice(Prob, symbol) {
        return ProbPrices[((Prob - symbol ^ -symbol) & 2047) >>> 2];
    }
  
    /** ce */
    /** ds */
    function decode(utf) {
        var i = 0, j = 0, x, y, z, l = utf.length, buf = [], charCodes = [];
        for (; i < l; ++i, ++j) {
            x = utf[i] & 255;
            if (!(x & 128)) {
                if (!x) {
                    /// It appears that this is binary data, so it cannot be converted to a string, so just send it back.
                    return utf;
                }
                charCodes[j] = x;
            } else if ((x & 224) == 192) {
                if (i + 1 >= l) {
                    /// It appears that this is binary data, so it cannot be converted to a string, so just send it back.
                    return utf;
                }
                y = utf[++i] & 255;
                if ((y & 192) != 128) {
                    /// It appears that this is binary data, so it cannot be converted to a string, so just send it back.
                    return utf;
                }
                charCodes[j] = ((x & 31) << 6) | (y & 63);
            } else if ((x & 240) == 224) {
                if (i + 2 >= l) {
                    /// It appears that this is binary data, so it cannot be converted to a string, so just send it back.
                    return utf;
                }
                y = utf[++i] & 255;
                if ((y & 192) != 128) {
                    /// It appears that this is binary data, so it cannot be converted to a string, so just send it back.
                    return utf;
                }
                z = utf[++i] & 255;
                if ((z & 192) != 128) {
                    /// It appears that this is binary data, so it cannot be converted to a string, so just send it back.
                    return utf;
                }
                charCodes[j] = ((x & 15) << 12) | ((y & 63) << 6) | (z & 63);
            } else {
                /// It appears that this is binary data, so it cannot be converted to a string, so just send it back.
                return utf;
            }
            if (j == 16383) {
                buf.push(String.fromCharCode.apply(String, charCodes));
                j = -1;
            }
        }
        if (j > 0) {
            charCodes.length = j;
            buf.push(String.fromCharCode.apply(String, charCodes));
        }
        return buf.join("");
    }
    /** de */
    /** cs */
    function encode(s) {
        var ch, chars = [], data, elen = 0, i, l = s.length;
        /// Be able to handle binary arrays and buffers.
        if (typeof s == "object") {
            return s;
        } else {
            $getChars(s, 0, l, chars, 0);
        }
        /// Add extra spaces in the array to break up the unicode symbols.
        for (i = 0; i < l; ++i) {
            ch = chars[i];
            if (ch >= 1 && ch <= 127) {
                ++elen;
            } else if (!ch || ch >= 128 && ch <= 2047) {
                elen += 2;
            } else {
                elen += 3;
            }
        }
        data = [];
        elen = 0;
        for (i = 0; i < l; ++i) {
            ch = chars[i];
            if (ch >= 1 && ch <= 127) {
                data[elen++] = ch << 24 >> 24;
            } else if (!ch || ch >= 128 && ch <= 2047) {
                data[elen++] = (192 | ch >> 6 & 31) << 24 >> 24;
                data[elen++] = (128 | ch & 63) << 24 >> 24;
            } else {
                data[elen++] = (224 | ch >> 12 & 15) << 24 >> 24;
                data[elen++] = (128 | ch >> 6 & 63) << 24 >> 24;
                data[elen++] = (128 | ch & 63) << 24 >> 24;
            }
        }
        return data;
    }
    /** ce */
  
    function toDouble(a) {
        return a[1] + a[0];
    }
  
    /** cs */
    function compress(str, mode, on_finish, on_progress) {
        var this$static = {},
            percent,
            cbn, /// A callback number should be supplied instead of on_finish() if we are using Web Workers.
            sync = typeof on_finish == "undefined" && typeof on_progress == "undefined";
      
        if (typeof on_finish != "function") {
            cbn = on_finish;
            on_finish = on_progress = 0;
        }
      
        on_progress = on_progress || function(percent) {
            if (typeof cbn == "undefined")
                return;
          
            return update_progress(percent, cbn);
        };
      
        on_finish = on_finish || function(res, err) {
            if (typeof cbn == "undefined")
                return;
          
            return postMessage({
                action: action_compress,
                cbn: cbn,
                result: res,
                error: err
            });
        };

        if (sync) {
            this$static.c = $LZMAByteArrayCompressor({}, encode(str), get_mode_obj(mode));
            while ($processChunk(this$static.c.chunker));
            return $toByteArray(this$static.c.output);
        }
      
        try {
            this$static.c = $LZMAByteArrayCompressor({}, encode(str), get_mode_obj(mode));
          
            on_progress(0);
        } catch (err) {
            return on_finish(null, err);
        }
      
        function do_action() {
            try {
                var res, start = (new Date()).getTime();
              
                while ($processChunk(this$static.c.chunker)) {
                    percent = toDouble(this$static.c.chunker.inBytesProcessed) / toDouble(this$static.c.length_0);
                    /// If about 200 miliseconds have passed, update the progress.
                    if ((new Date()).getTime() - start > 200) {
                        on_progress(percent);
                      
                        wait(do_action, 0);
                        return 0;
                    }
                }
              
                on_progress(1);
              
                res = $toByteArray(this$static.c.output);
              
                /// delay so we don’t catch errors from the on_finish handler
                wait(on_finish.bind(null, res), 0);
            } catch (err) {
                on_finish(null, err);
            }
        }
      
        ///NOTE: We need to wait to make sure it is always async.
        wait(do_action, 0);
    }
    /** ce */
    /** ds */
    function decompress(byte_arr, on_finish, on_progress) {
        var this$static = {},
            percent,
            cbn, /// A callback number should be supplied instead of on_finish() if we are using Web Workers.
            has_progress,
            len,
            sync = typeof on_finish == "undefined" && typeof on_progress == "undefined";

        if (typeof on_finish != "function") {
            cbn = on_finish;
            on_finish = on_progress = 0;
        }
      
        on_progress = on_progress || function(percent) {
            if (typeof cbn == "undefined")
                return;
          
            return update_progress(has_progress ? percent : -1, cbn);
        };
      
        on_finish = on_finish || function(res, err) {
            if (typeof cbn == "undefined")
                return;
          
            return postMessage({
                action: action_decompress,
                cbn: cbn,
                result: res,
                error: err
            });
        };

        if (sync) {
            this$static.d = $LZMAByteArrayDecompressor({}, byte_arr);
            while ($processChunk(this$static.d.chunker));
            return decode($toByteArray(this$static.d.output));
        }
      
        try {
            this$static.d = $LZMAByteArrayDecompressor({}, byte_arr);
          
            len = toDouble(this$static.d.length_0);
          
            ///NOTE: If the data was created via a stream, it will not have a length value, and therefore we can't calculate the progress.
            has_progress = len > -1;
          
            on_progress(0);
        } catch (err) {
            return on_finish(null, err);
        }
      
        function do_action() {
            try {
                var res, i = 0, start = (new Date()).getTime();
                while ($processChunk(this$static.d.chunker)) {
                    if (++i % 1000 == 0 && (new Date()).getTime() - start > 200) {
                        if (has_progress) {
                            percent = toDouble(this$static.d.chunker.decoder.nowPos64) / len;
                            /// If about 200 miliseconds have passed, update the progress.
                            on_progress(percent);
                        }
                      
                        ///NOTE: This allows other code to run, like the browser to update.
                        wait(do_action, 0);
                        return 0;
                    }
                }
              
                on_progress(1);
              
                res = decode($toByteArray(this$static.d.output));
              
                /// delay so we don’t catch errors from the on_finish handler
                wait(on_finish.bind(null, res), 0);
            } catch (err) {
                on_finish(null, err);
            }
        }
      
        ///NOTE: We need to wait to make sure it is always async.
        wait(do_action, 0);
    }
    /** de */
    /** cs */
    var get_mode_obj = (function () {
        /// s is dictionarySize
        /// f is fb
        /// m is matchFinder
        ///NOTE: Because some values are always the same, they have been removed.
        /// lc is always 3
        /// lp is always 0
        /// pb is always 2
        var modes = [
            {s: 16, f:  64, m: 0},
            {s: 20, f:  64, m: 0},
            {s: 19, f:  64, m: 1},
            {s: 20, f:  64, m: 1},
            {s: 21, f: 128, m: 1},
            {s: 22, f: 128, m: 1},
            {s: 23, f: 128, m: 1},
            {s: 24, f: 255, m: 1},
            {s: 25, f: 255, m: 1}
        ];
      
        return function (mode) {
            return modes[mode - 1] || modes[6];
        };
    }());
    /** ce */
  
    /// If we're in a Web Worker, create the onmessage() communication channel.
    ///NOTE: This seems to be the most reliable way to detect this.
    if (typeof onmessage != "undefined" && (typeof window == "undefined" || typeof window.document == "undefined")) {
        (function () {
            /* jshint -W020 */
            /// Create the global onmessage function.
            onmessage = function (e) {
                if (e && e.data) {
                    /** xs */
                    if (e.data.action == action_decompress) {
                        LZMA.decompress(e.data.data, e.data.cbn);
                    } else if (e.data.action == action_compress) {
                        LZMA.compress(e.data.data, e.data.mode, e.data.cbn);
                    }
                    /** xe */
                    /// co:if (e.data.action == action_compress) {
                    /// co:    LZMA.compress(e.data.data, e.data.mode, e.data.cbn);
                    /// co:}
                    /// do:if (e.data.action == action_decompress) {
                    /// do:    LZMA.decompress(e.data.data, e.data.cbn);
                    /// do:}
                }
            };
        }());
    }
      
    return {
        /** xs */
        compress:   compress,
        decompress: decompress,
        /** xe */
        /// co:compress:   compress
        /// do:decompress: decompress
    };
}());

/// This is used by browsers that do not support web workers (and possibly Node.js).
/* 原文件末尾的全局导出已移除，改为脚本内 const LZMA_JS */

  // ---------- 与佛论禅 佛曰 V1 ----------
  const FOYUE_KEY = new TextEncoder().encode('XDXDtudou@KeyFansClub^_^Encode!!'); // 32 字节
  const FOYUE_IV = new TextEncoder().encode('Potato@Key@_@=_='); // 16 字节
  const FOYUE_ESCAPE = '冥奢梵呐俱哆怯諳罰侄缽皤'; // 12 转义字
  const FOYUE_CHARS = '滅苦婆娑耶陀跋多漫都殿悉夜爍帝吉利阿無南那怛喝羯勝摩伽謹波者穆僧室藝尼瑟地彌菩提蘇醯盧呼舍佛參沙伊隸麼遮闍度蒙孕薩夷迦他姪豆特逝朋輸楞栗寫數曳諦羅曰咒即密若般故不實真訶切一除能等是上明大神知三藐耨得依諸世槃涅竟究想夢倒顛離遠怖恐有礙心所以亦智道。集盡死老至'; // 128 字
  const FOYUE_INDEX = new Map([...FOYUE_CHARS].map((c, i) => [c, i]));

  function utf16leEncode(text) {
    const bytes = new Uint8Array(text.length * 2);
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      bytes[2 * i] = code & 0xff;
      bytes[2 * i + 1] = code >> 8;
    }
    return bytes;
  }

  function utf16leDecode(bytes) {
    if (bytes.length % 2 !== 0) throw new Error('UTF-16LE 字节数为奇数');
    let out = '';
    for (let i = 0; i < bytes.length; i += 2) {
      out += String.fromCharCode(bytes[i] | (bytes[i + 1] << 8));
    }
    return out;
  }

  function foyueEncodeBody(text) {
    const cipher = aesCbcEncrypt(utf16leEncode(text), FOYUE_KEY, FOYUE_IV);
    let out = '';
    for (const byte of cipher) {
      if (byte >= 0x80) {
        out += FOYUE_ESCAPE[Math.floor(Math.random() * FOYUE_ESCAPE.length)];
        out += FOYUE_CHARS[byte ^ 0x80];
      } else {
        out += FOYUE_CHARS[byte];
      }
    }
    return out;
  }

  function foyueDecodeBody(body) {
    const bytes = [];
    const chars = [...body];
    for (let i = 0; i < chars.length; i++) {
      if (FOYUE_ESCAPE.includes(chars[i])) {
        const idx = FOYUE_INDEX.get(chars[++i]);
        if (idx === undefined) throw new Error('佛曰转义字后缺咒字');
        bytes.push(idx ^ 0x80);
      } else {
        const idx = FOYUE_INDEX.get(chars[i]);
        if (idx === undefined) throw new Error('非佛曰咒字: ' + chars[i]);
        bytes.push(idx);
      }
    }
    return utf16leDecode(aesCbcDecrypt(new Uint8Array(bytes), FOYUE_KEY, FOYUE_IV));
  }


  // ---------- MD5（纯 JS，佛又曰 EVP_BytesToKey 派生用） ----------
  function md5Bytes(input) {
    const S = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
      5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
      6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
    const K = [];
    for (let i = 0; i < 64; i++) K.push(Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296));
    const origLen = input.length;
    const paddedLen = ((origLen + 9 + 63) >> 6) << 6;
    const msg = new Uint8Array(paddedLen);
    msg.set(input);
    msg[origLen] = 0x80;
    const bitLen = origLen * 8;
    for (let i = 0; i < 4; i++) msg[paddedLen - 8 + i] = (bitLen >>> (8 * i)) & 0xff;
    for (let i = 0; i < 4; i++) msg[paddedLen - 4 + i] = Math.floor(bitLen / 4294967296) >>> (8 * i) & 0xff;
    let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    const M = new Uint32Array(16);
    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) {
        M[i] = msg[off + 4 * i] | (msg[off + 4 * i + 1] << 8) |
          (msg[off + 4 * i + 2] << 16) | (msg[off + 4 * i + 3] << 24);
      }
      let A = a0, B = b0, C = c0, D = d0;
      for (let i = 0; i < 64; i++) {
        let F, g;
        if (i < 16) { F = (B & C) | (~B & D); g = i; }
        else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
        else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
        else { F = C ^ (B | ~D); g = (7 * i) % 16; }
        const sum = (A + F + K[i] + M[g]) >>> 0;
        A = D; D = C; C = B;
        B = (B + ((sum << S[i]) | (sum >>> (32 - S[i])))) >>> 0;
      }
      a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0;
      c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
    }
    const out = new Uint8Array(16);
    [a0, b0, c0, d0].forEach((word, w) => {
      for (let i = 0; i < 4; i++) out[4 * w + i] = (word >>> (8 * i)) & 0xff;
    });
    return out;
  }

  // OpenSSL EVP_BytesToKey（MD5，1 轮）：口令 + 盐 -> key(32) + iv(16)
  function evpBytesToKey(password, salt) {
    const pass = new TextEncoder().encode(password);
    const parts = [];
    let prev = new Uint8Array(0);
    let total = 0;
    while (total < 48) {
      const buf = new Uint8Array(prev.length + pass.length + salt.length);
      buf.set(prev); buf.set(pass, prev.length); buf.set(salt, prev.length + pass.length);
      prev = md5Bytes(buf);
      parts.push(prev);
      total += prev.length;
    }
    const block = new Uint8Array(total);
    let pos = 0;
    for (const part of parts) { block.set(part, pos); pos += part.length; }
    return { key: block.slice(0, 32), iv: block.slice(32, 48) };
  }

  const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function base64Encode(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i += 3) {
      const a = bytes[i], b = bytes[i + 1], c = bytes[i + 2];
      out += B64_ALPHABET[a >> 2];
      out += B64_ALPHABET[((a & 3) << 4) | ((b ?? 0) >> 4)];
      out += b === undefined ? '=' : B64_ALPHABET[((b & 15) << 2) | ((c ?? 0) >> 6)];
      out += c === undefined ? '=' : B64_ALPHABET[c & 63];
    }
    return out;
  }
  function base64Decode(str) {
    const clean = str.replace(/=+$/, '');
    const out = [];
    let acc = 0, bits = 0;
    for (const ch of clean) {
      const v = B64_ALPHABET.indexOf(ch);
      if (v === -1) throw new Error('非 base64 字符: ' + ch);
      acc = (acc << 6) | v;
      bits += 6;
      if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 0xff); }
    }
    return new Uint8Array(out);
  }

  // ---------- 佛又曰（Takuron 重制版）/ 佛曰加密版 ----------
  // CryptoJS.AES.encrypt(明文, 口令) 的 OpenSSL 兼容形态：
  // base64('Salted__' + 8 字节随机盐 + AES-256-CBC 密文)，
  // key/iv 由 EVP_BytesToKey(MD5) 从口令+盐派生；站点切掉
  // base64 前 10 字符（'U2FsdGVkX1'），其余逐字换成佛字表。
  // 佛又曰默认口令 takuron.top；佛曰加密版同算法、仅前缀不同，
  // 默认口令未确证，解密时依次试 takuron.top 与空口令。
  // 自定义口令（箴言）加密的密文默认口令解不出，如实提示失败。
  const TAKURON_TABLE = {
    e: '啰', E: '羯', t: '婆', T: '提', a: '摩', A: '埵', o: '诃', O: '迦',
    i: '耶', I: '吉', n: '娑', N: '佛', s: '夜', S: '驮', h: '那', H: '谨',
    r: '悉', R: '墀', d: '阿', D: '呼', l: '萨', L: '尼', c: '陀', C: '唵',
    u: '唎', U: '伊', m: '卢', M: '喝', w: '帝', W: '烁', f: '醯', F: '蒙',
    g: '罚', G: '沙', y: '嚧', Y: '他', p: '南', P: '豆', b: '无', B: '孕',
    v: '菩', V: '伽', k: '怛', K: '俱', j: '哆', J: '度', x: '皤', X: '阇',
    q: '室', Q: '地', z: '利', Z: '遮', 0: '穆', 1: '参', 2: '舍', 3: '苏',
    4: '钵', 5: '曳', 6: '数', 7: '写', 8: '栗', 9: '楞', '+': '咩',
    '/': '输', '=': '漫',
  };
  const TAKURON_REVERSE = new Map(
    Object.entries(TAKURON_TABLE).map(([k, v]) => [v, k]));
  const TAKURON_CHARS = Object.values(TAKURON_TABLE).join('');
  const TAKURON_DEFAULT_KEY = 'takuron.top';

  function randomSalt() {
    const salt = new Uint8Array(8);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
      crypto.getRandomValues(salt);
    } else {
      for (let i = 0; i < 8; i++) salt[i] = Math.floor(Math.random() * 256);
    }
    return salt;
  }

  function takuronEncodeBody(text, password = TAKURON_DEFAULT_KEY) {
    const salt = randomSalt();
    const { key, iv } = evpBytesToKey(password, salt);
    const cipher = aesCbcEncrypt(new TextEncoder().encode(text), key, iv);
    const raw = new Uint8Array(16 + cipher.length);
    raw.set(new TextEncoder().encode('Salted__'));
    raw.set(salt, 8);
    raw.set(cipher, 16);
    return [...base64Encode(raw).slice(10)]
      .map((c) => TAKURON_TABLE[c] ?? c).join('');
  }

  function takuronDecodeBody(body, password = TAKURON_DEFAULT_KEY) {
    const b64 = 'U2FsdGVkX1' + [...body].map((c) => {
      const v = TAKURON_REVERSE.get(c);
      if (v === undefined) throw new Error('非佛又曰字表字符: ' + c);
      return v;
    }).join('');
    const raw = base64Decode(b64);
    if (raw.length < 32 ||
        new TextDecoder().decode(raw.slice(0, 8)) !== 'Salted__') {
      throw new Error('不是有效的佛又曰密文（Salted__ 头不对）');
    }
    const { key, iv } = evpBytesToKey(password, raw.slice(8, 16));
    const plain = aesCbcDecrypt(raw.slice(16), key, iv);
    return new TextDecoder('utf-8', { fatal: true }).decode(plain);
  }

  // ---------- 如是我闻 V2 ----------
  // 明文 UTF-8 -> 7z 容器（单文件 default，LZMA1 压缩）-> PKCS7 ->
  // AES-256-CBC（KEY/IV 同佛曰 V1）-> 每字节映射 256 字表一字。
  const FOYUE2_CHARS = '謹穆僧室藝瑟彌提蘇醯盧呼舍參沙伊隸麼遮闍度蒙孕薩夷他姪豆特逝輸楞栗寫數曳諦羅故實訶知三藐耨依槃涅竟究想夢倒顛遠怖恐礙以亦智盡老至吼足幽王告须弥灯护金刚游戏宝胜通药师琉璃普功德山善住过去七未来贤劫千五百万花亿定六方名号东月殿妙尊树根西皂焰北清数精进首下寂量诸多释迦牟尼勒阿閦陀中央众生在界者行于及虚空慈忧各令安稳休息昼夜修持心求诵此经能灭死消除毒害高开文殊利凉如念即说曰帝毘真陵乾梭哈敬禮奉祖先孝雙親守重師愛兄弟信朋友睦宗族和鄉夫婦教孫時便廣積陰難濟急恤孤憐貧創廟宇印造經捨藥施茶戒殺放橋路矜寡拔困粟惜福排解紛捐資';
  const FOYUE2_INDEX = new Map([...FOYUE2_CHARS].map((c, i) => [c, i]));

  const CRC32_TABLE = (() => {
    const table = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      table[n] = c >>> 0;
    }
    return table;
  })();
  function crc32(bytes) {
    let crc = 0xffffffff;
    for (const b of bytes) crc = CRC32_TABLE[(crc ^ b) & 0xff] ^ (crc >>> 8);
    return (crc ^ 0xffffffff) >>> 0;
  }

  // 7z UINT64 变长编码：首字节高位 1 的个数 = 后续字节数，
  // 首字节剩余位为值的高位，后续字节小端放低位。
  function sevenZipEncodeNumber(value) {
    let extra = 0;
    while (value >= (1 << (7 * (extra + 1))) && extra < 8) extra++;
    // 上式在 extra>=5 时移位溢出，改用幂比较兜底
    while (extra < 8 && value >= Math.pow(2, 7 * (extra + 1))) extra++;
    const out = [];
    let first = 0;
    for (let i = 0; i < extra; i++) first |= 0x80 >> i;
    first |= Math.floor(value / Math.pow(2, 8 * extra)) & (0xff >> (extra + 1));
    out.push(first);
    for (let i = 0; i < extra; i++) out.push(Math.floor(value / Math.pow(2, 8 * i)) & 0xff);
    return out;
  }
  function sevenZipDecodeNumber(bytes, pos) {
    const first = bytes[pos];
    let mask = 0x80, extra = 0;
    while (first & mask) { extra++; mask >>= 1; }
    // 后续字节小端拼低位，再接首字节剩余位作高位
    let low = 0;
    for (let i = extra - 1; i >= 0; i--) low = low * 256 + bytes[pos + 1 + i];
    const value = (first & (mask - 1)) * Math.pow(2, 8 * extra) + low;
    return { value, next: pos + 1 + extra };
  }

  // 解析单文件 7z 容器，取出 LZMA1 压缩流与参数。
  // 只处理如是我闻的形态（单 folder、单 coder、LZMA1），
  // 结构不符即抛错，不猜。
  function parseSevenZip(bytes) {
    const sig = [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c];
    if (bytes.length < 32 || sig.some((b, i) => bytes[i] !== b)) {
      throw new Error('不是 7z 容器（签名不对）');
    }
    const read64 = (off) => {
      let v = 0;
      for (let i = 7; i >= 0; i--) v = v * 256 + bytes[off + i];
      return v;
    };
    const nextHeaderOffset = read64(12);
    const nextHeaderSize = read64(20);
    const headerStart = 32 + nextHeaderOffset;
    const header = bytes.slice(headerStart, headerStart + nextHeaderSize);
    if (header.length < nextHeaderSize) throw new Error('7z 头截断');
    let pos = 0;
    const byte = () => header[pos++];
    const num = () => {
      const r = sevenZipDecodeNumber(header, pos);
      pos = r.next;
      return r.value;
    };
    let packSize = null, unpackSize = null, props = null;
    if (byte() !== 0x01 || byte() !== 0x04) throw new Error('7z 头结构不支持');
    for (;;) {
      const section = byte();
      if (section === 0x00) break;
      if (section === 0x06) { // PackInfo
        num(); // packPos
        const numPack = num();
        for (;;) {
          const id = byte();
          if (id === 0x00) break;
          if (id === 0x09) { for (let i = 0; i < numPack; i++) packSize = num(); }
          else if (id === 0x0a) { if (!byte()) pos += Math.ceil(numPack / 8); pos += 4 * numPack; }
          else throw new Error('7z PackInfo 未知字段 ' + id);
        }
      } else if (section === 0x07) { // UnpackInfo
        if (byte() !== 0x0b) throw new Error('7z UnpackInfo 结构不支持');
        const numFolders = num();
        if (byte() !== 0x00) throw new Error('7z 外部 folder 不支持');
        for (let f = 0; f < numFolders; f++) {
          const numCoders = num();
          for (let c = 0; c < numCoders; c++) {
            const flags = byte();
            const idSize = flags & 0x0f;
            const id = [...header.slice(pos, pos + idSize)];
            pos += idSize;
            if (flags & 0x10) { num(); num(); }
            if (flags & 0x20) {
              const propsSize = num();
              if (id.join(',') === '3,1,1') props = header.slice(pos, pos + propsSize);
              pos += propsSize;
            }
          }
        }
        if (byte() !== 0x0c) throw new Error('7z 缺 CodersUnpackSize');
        unpackSize = num();
        // 可能还有 folder CRC（0x0a）后以 0x00 结束
        let id = byte();
        if (id === 0x0a) {
          if (!byte()) pos += Math.ceil(numFolders / 8);
          pos += 4 * numFolders;
          id = byte();
        }
        if (id !== 0x00) throw new Error('7z UnpackInfo 尾部不支持');
      } else if (section === 0x08) { // SubStreamsInfo：跳过
        for (;;) {
          const id = byte();
          if (id === 0x00) break;
          if (id === 0x0d) num();
          else if (id === 0x09) num();
          else if (id === 0x0a) { if (!byte()) pos += 1; pos += 4; }
          else throw new Error('7z SubStreamsInfo 未知字段 ' + id);
        }
      } else {
        throw new Error('7z 头未知段 ' + section);
      }
    }
    if (packSize === null || unpackSize === null || !props || props.length !== 5) {
      throw new Error('7z 头缺 LZMA 参数');
    }
    const packed = bytes.slice(32, 32 + packSize);
    if (packed.length < packSize) throw new Error('7z 压缩流截断');
    return { packed, unpackSize, props };
  }

  // 构造与原版同形的单文件 7z 容器（文件名 default，LZMA1）。
  function buildSevenZip(plainBytes) {
    // LZMA-JS compress 接受字节数组，输出 .lzma alone 格式
    // （13 字节头：props + 字典大小 + 解压大小），去头即 7z 压缩流。
    const alone = LZMA_JS.compress(Array.from(plainBytes), 1);
    const aloneBytes = Uint8Array.from(alone, (b) => b & 0xff);
    const props = aloneBytes.slice(0, 5);
    const packed = aloneBytes.slice(13);
    const fileCrc = crc32(plainBytes);
    const header = [];
    const push = (...bs) => header.push(...bs);
    const pushNum = (v) => header.push(...sevenZipEncodeNumber(v));
    push(0x01, 0x04); // Header, MainStreamsInfo
    push(0x06); pushNum(0); pushNum(1); // PackInfo: packPos, numPackStreams
    push(0x09); pushNum(packed.length); // Size
    push(0x00); // End PackInfo
    push(0x07, 0x0b); pushNum(1); push(0x00); // UnpackInfo, Folder, numFolders, external
    pushNum(1); // numCoders
    push(0x23, 0x03, 0x01, 0x01); // coder: id 3 字节 + 有 props，LZMA1
    pushNum(props.length); push(...props);
    push(0x0c); pushNum(plainBytes.length); // CodersUnpackSize
    push(0x00); // End UnpackInfo
    push(0x08, 0x0a, 0x01); // SubStreamsInfo, CRC, allDefined
    for (let i = 0; i < 4; i++) push((fileCrc >>> (8 * i)) & 0xff);
    push(0x00, 0x00); // End SubStreamsInfo, End MainStreamsInfo
    push(0x05); pushNum(1); // FilesInfo, numFiles
    const nameBytes = [];
    for (const ch of 'default') { nameBytes.push(ch.charCodeAt(0), 0); }
    nameBytes.push(0, 0);
    push(0x11); pushNum(1 + nameBytes.length); push(0x00); push(...nameBytes); // Name
    push(0x14); pushNum(10); push(0x01, 0x00); // MTime: size, allDefined, external
    push(0, 0, 0, 0, 0, 0, 0, 0); // FILETIME 置零（原版为当前时间，解码端不校验）
    push(0x15); pushNum(6); push(0x01, 0x00, 0x20, 0x00, 0x00, 0x00); // Attributes
    push(0x00, 0x00); // End FilesInfo, End Header
    const headerBytes = new Uint8Array(header);
    const out = new Uint8Array(32 + packed.length + headerBytes.length);
    out.set([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04]); // 签名 + 版本
    const write64 = (off, v) => {
      for (let i = 0; i < 8; i++) out[off + i] = Math.floor(v / Math.pow(2, 8 * i)) & 0xff;
    };
    write64(12, packed.length); // nextHeaderOffset
    write64(20, headerBytes.length); // nextHeaderSize
    const nextHeaderCrc = crc32(headerBytes);
    for (let i = 0; i < 4; i++) out[28 + i] = (nextHeaderCrc >>> (8 * i)) & 0xff;
    const startHeaderCrc = crc32(out.slice(12, 32));
    for (let i = 0; i < 4; i++) out[8 + i] = (startHeaderCrc >>> (8 * i)) & 0xff;
    out.set(packed, 32);
    out.set(headerBytes, 32 + packed.length);
    return out;
  }

  function foyue2EncodeBody(text) {
    if (!text) throw new Error('明文为空，无法加密为如是我闻');
    const container = buildSevenZip(new TextEncoder().encode(text));
    const cipher = aesCbcEncrypt(container, FOYUE_KEY, FOYUE_IV);
    return [...cipher].map((b) => FOYUE2_CHARS[b]).join('');
  }

  function foyue2DecodeBody(body) {
    const bytes = new Uint8Array([...body].map((c) => {
      const idx = FOYUE2_INDEX.get(c);
      if (idx === undefined) throw new Error('非如是我闻字表字符: ' + c);
      return idx;
    }));
    const container = aesCbcDecrypt(bytes, FOYUE_KEY, FOYUE_IV);
    const { packed, unpackSize, props } = parseSevenZip(container);
    // 拼 .lzma alone 头交给 LZMA-JS 解压
    const alone = new Uint8Array(13 + packed.length);
    alone.set(props, 0);
    for (let i = 0; i < 8; i++) {
      alone[5 + i] = Math.floor(unpackSize / Math.pow(2, 8 * i)) & 0xff;
    }
    alone.set(packed, 13);
    const result = LZMA_JS.decompress(alone);
    // LZMA-JS 对合法 UTF-8（BMP）返回字符串，含 4 字节字符/二进制
    // 时返回字节数组；两种都归一到明文并校验。
    if (typeof result === 'string') {
      if (new TextEncoder().encode(result).length !== unpackSize) {
        throw new Error('如是我闻解压长度不符');
      }
      return result;
    }
    const plainBytes = Uint8Array.from(result, (b) => b & 0xff);
    if (plainBytes.length !== unpackSize) throw new Error('如是我闻解压长度不符');
    return new TextDecoder('utf-8', { fatal: true }).decode(plainBytes);
  }

  // ---------- 统一接口与判型 ----------
  const TYPES = {
    bjx: { label: '百家姓暗号', encode: bjxEncode, decode: bjxDecode },
    cv: { label: '核心价值观', encode: cvEncode, decode: cvDecode },
    foyue: {
      label: '佛曰',
      encode: (t) => '佛曰：' + foyueEncodeBody(t),
      decode: (t) => foyueDecodeBody(t.replace(/^佛曰[:：]/, '').replace(/\s+/g, '')),
    },
    foyue2: {
      label: '如是我闻',
      encode: (t) => '如是我闻：' + foyue2EncodeBody(t),
      decode: (t) => foyue2DecodeBody(t.replace(/^如是我闻[:：]/, '').replace(/\s+/g, '')),
    },
    foyouyue: {
      label: '佛又曰',
      encode: (t) => '佛又曰：' + takuronEncodeBody(t),
      decode: (t) => takuronDecodeBody(t.replace(/^佛又曰[:：]/, '').replace(/\s+/g, '')),
    },
    // 佛曰加密版：与佛又曰同算法、仅前缀为「佛曰：」。
    // 默认口令未确证，解密依次试 takuron.top 与空口令；
    // 加密入口不单设（与佛又曰只差前缀，统一用佛又曰）。
    foyuex: {
      label: '佛曰（加密版）',
      encode: (t) => '佛曰：' + takuronEncodeBody(t),
      decode: (t) => {
        const body = t.replace(/^佛曰[:：]/, '').replace(/\s+/g, '');
        let lastErr;
        for (const pw of [TAKURON_DEFAULT_KEY, '']) {
          try { return takuronDecodeBody(body, pw); } catch (e) { lastErr = e; }
        }
        throw lastErr;
      },
    },
  };


  // ---------- 磁力「火车头」补全 ----------
  // 裸哈希三类：40 位 hex（btih v1）、32 位 Base32（btih v1）、
  // 64 位 hex（btmh v2，sha256，前缀 1220）。另认 urn:btih:/btih: 前缀形。
  function completeMagnetHead(text) {
    const t = String(text).trim();
    let m = t.match(/^(?:urn:)?btih:([0-9a-fA-F]{40}|[A-Za-z2-7]{32})$/i);
    if (m) return 'magnet:?xt=urn:btih:' + normalizeBtih(m[1]);
    m = t.match(/^(?:urn:)?btmh:(?:1220)?([0-9a-fA-F]{64})$/i);
    if (m) return 'magnet:?xt=urn:btmh:1220' + m[1].toLowerCase();
    if (/^[0-9a-fA-F]{40}$/.test(t)) return 'magnet:?xt=urn:btih:' + t.toLowerCase();
    if (/^[A-Za-z2-7]{32}$/.test(t)) return 'magnet:?xt=urn:btih:' + t.toUpperCase();
    if (/^[0-9a-fA-F]{64}$/.test(t)) return 'magnet:?xt=urn:btmh:1220' + t.toLowerCase();
    return null;
  }
  function normalizeBtih(hash) {
    return /^[0-9a-fA-F]{40}$/.test(hash) ? hash.toLowerCase() : hash.toUpperCase();
  }
  function isBareMagnetHash(text) {
    return completeMagnetHead(text) !== null && !/^magnet:/i.test(String(text).trim());
  }
  // 解密/转换结果补全：整段是裸哈希（或 btih: 形）时无条件补火车头；
  // 已是完整 magnet 或其它文本原样返回。
  function applyMagnetHead(plain) {
    if (typeof plain !== 'string') return plain;
    return completeMagnetHead(plain) || plain;
  }
  // 加密入口：输入整段是裸哈希时，加密补全后的完整磁力（收件人解开即可用）
  function encodeAny(type, text) {
    return TYPES[type].encode(applyMagnetHead(text.trim()));
  }

  // 页面裸哈希误报策略：须独立成词、字母数字混合（排除纯数字/纯字母串），
  // 且满足其一：整段文本就是哈希本身（论坛单独发哈希的常见形态），
  // 或上下文含磁力相关词。64 位 hex 与 SHA256 校验码同形，同等要求。
  const MAGNET_CONTEXT_RE = /磁力|种子|下载|火车头|链接|资源|哈希|magnet|btih|btmh|torrent|ed2k/i;
  function shouldAnnotateBareHash(hash, contextText) {
    if (!/[0-9]/.test(hash) || !/[A-Za-z]/.test(hash)) return false;
    const ctx = String(contextText || '');
    if (ctx.trim() === hash) return true;
    return MAGNET_CONTEXT_RE.test(ctx);
  }

  // 在一段文本里找明文磁力与裸哈希，返回 [{start,end,original,plain,kind}]
  // plain 为补全后的完整磁力（复制/打开用）；完整磁力只取连续部分，
  // 尾随中文标点不算入。
  function findMagnetHits(text, contextText) {
    const hits = [];
    const fullRe = /magnet:\?xt=urn:(?:btih|btmh):[A-Za-z0-9]+(?:&[^\s<>"'）】》」』]+)?/gi;
    let m;
    while ((m = fullRe.exec(text)) !== null) {
      const original = m[0].replace(/[，。、；：！？.,;:!?]+$/, '');
      hits.push({ start: m.index, end: m.index + original.length, original, plain: original, kind: 'magnet' });
    }
    const bareRe = /(?<![0-9A-Za-z])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[A-Za-z2-7]{32})(?![0-9A-Za-z])/g;
    while ((m = bareRe.exec(text)) !== null) {
      const hash = m[0];
      if (hits.some((h) => m.index < h.end && m.index + hash.length > h.start)) continue;
      if (!shouldAnnotateBareHash(hash, contextText ?? text)) continue;
      hits.push({
        start: m.index, end: m.index + hash.length, original: hash,
        plain: completeMagnetHead(hash), kind: 'bare-hash',
      });
    }
    return hits.sort((a, b) => a.start - b.start);
  }

  function looksLikeLinkOrText(s) {
    if (/^(https?:\/\/|magnet:\?|ed2k:\/\/|thunder:\/\/|ftp:\/\/)/i.test(s)) return true;
    if (isBareMagnetHash(s.trim())) return true; // 裸磁力哈希（无火车头）
    if (/^[A-Za-z0-9][\w.-]*\.[A-Za-z]{2,}(\/\S*)?$/.test(s)) return true;
    // 可打印 ASCII 且含链接特征字符
    return s.length >= 12 && /^[\x21-\x7e]+$/.test(s) && /[:/.]/.test(s);
  }

  function isPrintableText(s) {
    if (!s) return false;
    let ok = 0;
    for (const ch of s) {
      const code = ch.codePointAt(0);
      if (code >= 0x20 && code !== 0x7f) ok++;
    }
    return ok / [...s].length >= 0.95;
  }

  // 自动判型解密；成功返回 {type, plain}，失败返回 null
  function tryDecodeAny(text) {
    const t = text.trim();
    // 与佛论禅系：识别出格式但解不出（多为自定义口令）时返回
    // plain:null，UI 给明确失败提示，不假装成功也不静默吞掉。
    if (/^如是我闻[:：]/.test(t)) {
      try { return { type: 'foyue2', plain: applyMagnetHead(TYPES.foyue2.decode(t)) }; }
      catch { return { type: 'foyue2', plain: null }; }
    }
    if (/^佛又曰[:：]/.test(t)) {
      try { return { type: 'foyouyue', plain: applyMagnetHead(TYPES.foyouyue.decode(t)) }; }
      catch { return { type: 'foyouyue', plain: null }; }
    }
    if (/^佛曰[:：]/.test(t)) {
      try { return { type: 'foyue', plain: applyMagnetHead(TYPES.foyue.decode(t)) }; } catch { /* 再试加密版 */ }
      try { return { type: 'foyuex', plain: applyMagnetHead(TYPES.foyuex.decode(t)) }; }
      catch { return { type: 'foyuex', plain: null }; }
    }
    const compact = t.replace(/\s+/g, '');
    if (/^(?:富强|民主|文明|和谐|自由|平等|公正|法治|爱国|敬业|诚信|友善)+$/.test(compact)) {
      try {
        const plain = cvDecode(compact);
        if (isPrintableText(plain)) return { type: 'cv', plain: applyMagnetHead(plain) };
      } catch { /* fallthrough */ }
    }
    if ([...compact].every((c) => BJX_DEC.has(c)) && compact.length >= 8) {
      try {
        const plain = bjxDecode(compact);
        if (looksLikeLinkOrText(plain)) return { type: 'bjx', plain: applyMagnetHead(plain) };
      } catch { /* fallthrough */ }
    }
    // 无前缀佛曰密文（整串咒字/转义字）
    if (compact.length >= 16 && [...compact].every((c) => FOYUE_INDEX.has(c) || FOYUE_ESCAPE.includes(c))) {
      try {
        const plain = foyueDecodeBody(compact);
        if (isPrintableText(plain)) return { type: 'foyue', plain: applyMagnetHead(plain) };
      } catch { /* fallthrough */ }
    }
    return null;
  }

  // Node 测试导出（浏览器中 module 不存在，跳过）
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      bjxEncode, bjxDecode, cvEncode, cvDecode,
      foyueEncodeBody, foyueDecodeBody, foyue2EncodeBody, foyue2DecodeBody,
      takuronEncodeBody, takuronDecodeBody, md5Bytes, tryDecodeAny, TYPES,
      aesCbcEncrypt, aesCbcDecrypt,
      completeMagnetHead, isBareMagnetHash, applyMagnetHead, encodeAny,
      shouldAnnotateBareHash, findMagnetHits,
    };
    return;
  }

  /* ============================================================
   * UI 层（shadow DOM 隔离，不污染页面）
   * ============================================================ */
  const state = {
    autoDetect: typeof GM_getValue === 'function' ? GM_getValue('autoDetect', true) : true,
    // 直接解密模式（默认）：密文明文就地显示+复制按钮；
    // 徽标模式：保留密文，点徽标弹窗看明文。
    directMode: typeof GM_getValue === 'function' ? GM_getValue('directMode', true) : true,
    // 选中文本工具条：自动解密已覆盖多数场景，默认关闭防打扰；
    // Alt+Shift+D 或油猴菜单开关，状态持久化。
    selectionToolbar: typeof GM_getValue === 'function' ? GM_getValue('selectionToolbar', false) : false,
    // 隐藏内容显形：emoji/标点小链接补网盘胶囊、同背景色文字高亮显形，默认开。
    revealHidden: typeof GM_getValue === 'function' ? GM_getValue('revealHidden', true) : true,
    badgeCount: 0,
  };
  const hitRenderers = []; // 已标注节点的重渲染函数（模式切换时用）

  /* ---------- 设计系统（v0.4） ----------
   * 翡翠墨绿两段式：白色明文内框 / 操作按钮（类型整合进切换按钮，无左侧标签省宽度）。
   * 组件自带浅色（暗色模式下深色）表面，在任意页面背景上都成立；
   * 页面内组件与 shadow 浮层共用同一套令牌，视觉统一。
   * 令牌：墨绿文字 #0b3d2e、翡翠强调 #0a9d6c→#0e7c5b 渐变、
   * 薄荷底 #eefaf3→#dcf5e7、细边框 rgba(10,157,108,.32)、
   * 明文内框近白、绿色调柔和阴影；圆角 14/10/999 三档。 */
  const CD_TOKENS = `
    --cd-ink: #0b3d2e; --cd-ink-soft: #2c5f4c; --cd-muted: #5f8574;
    --cd-accent: #0a9d6c; --cd-accent-deep: #0e7c5b; --cd-accent-ink: #ffffff;
    --cd-surface: linear-gradient(135deg, #f2fbf5 0%, #e2f6ea 55%, #d7f2e2 100%);
    --cd-plain-bg: rgba(255,255,255,.92); --cd-plain-ink: #0a4a34;
    --cd-border: rgba(10,157,108,.34); --cd-border-soft: rgba(10,157,108,.18);
    --cd-btn-bg: rgba(255,255,255,.85); --cd-btn-hover: #ffffff;
    --cd-shadow: 0 1px 2px rgba(6,60,40,.07), 0 6px 18px -8px rgba(6,90,58,.28);
    --cd-shadow-pop: 0 2px 6px rgba(6,60,40,.10), 0 18px 44px -12px rgba(6,80,52,.38);
    --cd-warn-ink: #7a4d00; --cd-warn-border: rgba(217,164,32,.45);
    --cd-warn-surface: linear-gradient(135deg, #fffaf0, #fdf0d3);
    --cd-font: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
      "Hiragino Sans GB", "Microsoft YaHei", system-ui, sans-serif;
    --cd-mono: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace;`;
  const CD_TOKENS_DARK = `
    --cd-ink: #d9f5e6; --cd-ink-soft: #a9dcc2; --cd-muted: #7fb59b;
    --cd-accent: #2fce94; --cd-accent-deep: #17b57e; --cd-accent-ink: #04241a;
    --cd-surface: linear-gradient(135deg, #0a2b20 0%, #0c3527 55%, #0a2e22 100%);
    --cd-plain-bg: rgba(255,255,255,.07); --cd-plain-ink: #c9f2dd;
    --cd-border: rgba(47,206,148,.38); --cd-border-soft: rgba(47,206,148,.20);
    --cd-btn-bg: rgba(255,255,255,.08); --cd-btn-hover: rgba(255,255,255,.16);
    --cd-shadow: 0 1px 2px rgba(0,0,0,.35), 0 8px 22px -10px rgba(0,0,0,.55);
    --cd-shadow-pop: 0 2px 8px rgba(0,0,0,.4), 0 22px 50px -14px rgba(0,0,0,.65);
    --cd-warn-ink: #f3d189; --cd-warn-border: rgba(217,164,32,.5);
    --cd-warn-surface: linear-gradient(135deg, #2e2410, #3a2d12);`;
  const CD_BTN_CSS = `
    display: inline-flex; align-items: center; gap: 4px; flex: none;
    font-family: var(--cd-font); font-size: 12.5px; font-weight: 600; line-height: 1;
    letter-spacing: .01em; color: var(--cd-ink); background: var(--cd-btn-bg);
    border: 1px solid var(--cd-border-soft); border-radius: 999px;
    padding: 6px 11px; margin: 0; cursor: pointer; white-space: nowrap;
    box-shadow: 0 1px 2px rgba(6,60,40,.06);
    transition: background .16s ease, border-color .16s ease, color .16s ease,
      transform .16s ease, box-shadow .16s ease;`;
  // 注意：每条规则必须带完整选择器，否则 :active/:focus-visible 会变成
  // 全局规则，点击任意页面都会让整页 scale(.97)（v0.5.0 实测 bug）。
  const cdBtnStates = (sel) => `
    ${sel}:hover { background: var(--cd-btn-hover); border-color: var(--cd-border);
      transform: translateY(-.5px); box-shadow: 0 3px 8px -3px rgba(6,90,58,.35); }
    ${sel}:active { transform: translateY(0) scale(.97); box-shadow: none; }
    ${sel}:focus-visible { outline: 2px solid var(--cd-accent); outline-offset: 2px; }`;

  // 页面内组件样式（唯一前缀 cdx-，注入一次；明文保持可选中）
  const PAGE_CSS = `
    .cdx, .cdx-fab, .cdx-badge { ${CD_TOKENS} }
    @media (prefers-color-scheme: dark) { .cdx, .cdx-fab, .cdx-badge { ${CD_TOKENS_DARK} } }
    .cdx { box-sizing: border-box; font-family: var(--cd-font); font-size: .94em;
      line-height: 1.45; color: var(--cd-ink); background: var(--cd-surface);
      border: 1px solid var(--cd-border); box-shadow: var(--cd-shadow);
      align-items: center; gap: 8px; text-align: left; }
    .cdx *, .cdx-fab { box-sizing: border-box; }
    .cdx-block { display: flex; width: 100%; max-width: 100%; margin: .45em 0;
      padding: 7px 8px; border-radius: 14px; }
    .cdx-inline { display: inline-flex; max-width: min(100%, calc(100vw - 24px));
      margin: 0 .18em; padding: 3px 4px; border-radius: 999px;
      vertical-align: middle; gap: 6px; }
    /* 两段式：无左侧类型标签，类型整合进切换按钮（还原百家姓/解密），
       省下的宽度全给明文框；极窄屏按钮只剩短文案（还原） */
    .cdx-txt-short { display: none; }
    /* 明文/原文一律单行：flex 吃剩余宽度，超出省略号截断不换行；
       操作区 flex:none 不被挤压，完整内容靠 title/复制可达 */
    .cdx-plain { flex: 1 1 auto; min-width: 0; background: var(--cd-plain-bg);
      border: 1px solid var(--cd-border-soft); color: var(--cd-plain-ink);
      padding: 5px 10px; font-size: .96em; white-space: nowrap;
      overflow: hidden; text-overflow: ellipsis; text-decoration: none; }
    .cdx-block .cdx-plain { border-radius: 10px; }
    .cdx-inline .cdx-plain { border-radius: 999px;
      max-width: min(52ch, 58vw); }
    a.cdx-plain { font-family: var(--cd-mono); font-size: .9em; text-decoration: none;
      color: var(--cd-accent-deep); }
    a.cdx-plain:hover { text-decoration: underline; text-underline-offset: 3px;
      text-decoration-thickness: 1px; }
    a.cdx-plain:focus-visible { outline: 2px solid var(--cd-accent); outline-offset: 1px; }
    .cdx-plain.cdx-is-original { color: var(--cd-muted); font-family: var(--cd-mono);
      font-size: .88em; }
    .cdx-actions { display: inline-flex; gap: 5px; flex: none; }
    .cdx .cdx-btn { ${CD_BTN_CSS} }
    ${cdBtnStates('.cdx .cdx-btn')}
    .cdx .cdx-btn svg { width: 13px; height: 13px; flex: none; }
    .cdx .cdx-btn.cdx-primary { color: var(--cd-accent-ink); border-color: transparent;
      background: linear-gradient(135deg, var(--cd-accent), var(--cd-accent-deep));
      box-shadow: 0 3px 10px -4px rgba(10,157,108,.65); }
    .cdx .cdx-btn.cdx-primary:hover { filter: brightness(1.06); }
    .cdx .cdx-btn.cdx-copied { color: var(--cd-accent-ink); border-color: transparent;
      background: linear-gradient(135deg, #12b981, #0a8a5f); }
    .cdx .cdx-btn.cdx-failed { color: #b3261e; border-color: rgba(179,38,30,.4); }
    .cdx-original-text { display: inline-block; max-width: min(38ch, 52vw);
      white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
      vertical-align: middle; }
    .cdx-badge { ${CD_BTN_CSS} margin: 0 .18em; vertical-align: middle;
      background: var(--cd-surface); border-color: var(--cd-border);
      box-shadow: var(--cd-shadow); }
    ${cdBtnStates('.cdx-badge')}
    .cdx-badge svg { width: 13px; height: 13px; flex: none; }
    .cdx.cdx-warn { background: var(--cd-warn-surface); border-color: var(--cd-warn-border); }
    .cdx.cdx-warn .cdx-btn { color: var(--cd-warn-ink); border-color: var(--cd-warn-border); }
    .cdx-fab { position: fixed; left: 12px; bottom: 12px; z-index: 2147483646;
      ${CD_BTN_CSS} padding: 7px 13px; opacity: .55;
      background: var(--cd-surface); border-color: var(--cd-border);
      box-shadow: var(--cd-shadow);
      transition: opacity .16s ease, transform .16s ease, box-shadow .16s ease; }
    .cdx-fab:hover { opacity: 1; transform: translateY(-.5px);
      box-shadow: var(--cd-shadow-pop); }
    .cdx-fab:active { transform: scale(.97); }
    .cdx-fab:focus-visible { opacity: 1; outline: 2px solid var(--cd-accent);
      outline-offset: 2px; }
    /* 隐藏内容显形（v0.6）：小链接网盘胶囊 + 同色文字琥珀显形 */
    .cdx-chip { ${CD_TOKENS} display: inline-flex; align-items: center; gap: 6px;
      vertical-align: middle; margin: 0 .3em; padding: 3px 4px 3px 10px;
      font-family: var(--cd-font); font-size: 12.5px; font-weight: 600; line-height: 1.4;
      color: var(--cd-ink); background: var(--cd-surface);
      border: 1px solid var(--cd-border); border-radius: 999px;
      box-shadow: var(--cd-shadow); white-space: nowrap; }
    .cdx-chip a { color: var(--cd-ink); text-decoration: none; }
    .cdx-chip a:hover { text-decoration: underline; text-underline-offset: 3px; }
    .cdx-chip .cdx-pwd { color: var(--cd-ink-soft); font-weight: 500; }
    .cdx-chip .cdx-btn { ${CD_BTN_CSS} padding: 3px 9px; font-size: 11.5px; }
    ${cdBtnStates('.cdx-chip .cdx-btn')}
    /* 同色隐藏文字：与网盘胶囊同款包裹，琥珀描边区分来源 */
    .cdx-reveal-chip { border-color: rgba(201,138,0,.55) !important;
      background: linear-gradient(180deg, #fffdf4, #fdf3d7) !important;
      color: #6b4a00 !important; }
    .cdx-reveal-chip * { color: inherit !important; background: transparent !important; }
    @media (prefers-color-scheme: dark) {
      .cdx-reveal-chip { background: linear-gradient(180deg, #2b2410, #241d0c) !important;
        color: #ffd97a !important; border-color: rgba(245,183,49,.5) !important; }
    }
    /* 窄屏：不换行、不把明文框挤到第二行，只收紧间距字号，
       明文框靠 flex 收缩多截断，按钮保持完整 */
    @media (max-width: 560px) {
      .cdx-block { gap: 6px; padding: 6px; }
      .cdx-inline { gap: 5px; padding: 3px;
        max-width: min(100%, calc(100vw - 16px)); }
      .cdx-inline .cdx-plain { max-width: min(40ch, 46vw); }
      .cdx-plain { padding: 5px 8px; }
      .cdx .cdx-btn { padding: 5px 9px; font-size: 12px; }
    }
    /* 极窄：切换按钮只剩短文案（还原百家姓→还原），类型靠 title */
    @media (max-width: 380px) {
      .cdx-block { gap: 5px; padding: 5px; border-radius: 12px; }
      .cdx-inline { gap: 4px; padding: 2px; }
      .cdx-inline .cdx-plain { max-width: min(32ch, 38vw); }
      .cdx-txt-full { display: none; }
      .cdx-txt-short { display: inline; }
      .cdx-plain { padding: 4px 7px; font-size: .9em; }
      .cdx-actions { gap: 4px; }
      .cdx .cdx-btn { padding: 5px 8px; font-size: 11.5px; }
    }
    @media (prefers-reduced-motion: reduce) {
      .cdx, .cdx *, .cdx-fab { transition: none !important; }
      .cdx .cdx-btn:hover, .cdx-badge:hover, .cdx-fab:hover { transform: none; }
    }`;
  function ensurePageStyle() {
    if (document.getElementById('cipher-decoder-style')) return;
    const style = document.createElement('style');
    style.id = 'cipher-decoder-style';
    style.textContent = PAGE_CSS;
    (document.head || document.documentElement).appendChild(style);
  }

  const host = document.createElement('div');
  host.id = 'cipher-decoder-host';
  const shadow = host.attachShadow({ mode: 'open' });
  shadow.innerHTML = `
    <style>
      :host { all: initial; ${CD_TOKENS} }
      @media (prefers-color-scheme: dark) { :host { ${CD_TOKENS_DARK} } }
      .cd-box { position: fixed; z-index: 2147483647; color: var(--cd-ink);
        background: var(--cd-surface); border: 1px solid var(--cd-border);
        border-radius: 16px; box-shadow: var(--cd-shadow-pop);
        font: 14px/1.55 var(--cd-font); padding: 14px; max-width: min(520px, 92vw);
        backdrop-filter: blur(10px) saturate(1.3); -webkit-backdrop-filter: blur(10px) saturate(1.3); }
      .cd-title { display: flex; align-items: center; gap: 8px; font-weight: 700;
        font-size: 13.5px; letter-spacing: .03em; margin-bottom: 9px; }
      .cd-title::before { content: ""; width: 7px; height: 7px; border-radius: 50%;
        background: linear-gradient(135deg, var(--cd-accent), var(--cd-accent-deep));
        box-shadow: 0 0 0 3px var(--cd-border-soft); flex: none; }
      .cd-plain { white-space: pre-wrap; word-break: break-all; overflow-wrap: anywhere;
        background: var(--cd-plain-bg); border: 1px solid var(--cd-border-soft);
        color: var(--cd-plain-ink); border-radius: 11px; padding: 9px 11px;
        max-height: 40vh; overflow: auto; font-size: 13.5px; }
      .cd-row { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 10px; align-items: center; }
      button { ${CD_BTN_CSS} padding: 7px 13px; font-size: 13px; }
      ${cdBtnStates('button')}
      button svg { width: 13px; height: 13px; flex: none; }
      button.cd-primary { color: var(--cd-accent-ink); border-color: transparent;
        background: linear-gradient(135deg, var(--cd-accent), var(--cd-accent-deep));
        box-shadow: 0 3px 10px -4px rgba(10,157,108,.65); }
      button.cd-primary:hover { filter: brightness(1.06); }
      button.cd-copied { color: var(--cd-accent-ink); border-color: transparent;
        background: linear-gradient(135deg, #12b981, #0a8a5f); }
      button.cdx-failed { color: #b3261e; border-color: rgba(179,38,30,.4); }
      textarea, select { font: inherit; font-size: 13px; color: var(--cd-ink);
        background: var(--cd-plain-bg); border: 1px solid var(--cd-border-soft);
        border-radius: 11px; padding: 8px 10px; outline: none;
        transition: border-color .16s ease, box-shadow .16s ease; }
      textarea:focus, select:focus { border-color: var(--cd-accent);
        box-shadow: 0 0 0 3px var(--cd-border-soft); }
      textarea { width: 100%; box-sizing: border-box; min-height: 76px; resize: vertical; }
      select { border-radius: 999px; padding: 6px 10px; cursor: pointer; }
      .cd-toolbar { display: flex; gap: 5px; padding: 2px; flex-wrap: wrap; max-width: min(520px, 92vw); }
      .cd-toast { position: fixed; left: 50%; bottom: 32px;
        transform: translateX(-50%) translateY(6px);
        z-index: 2147483647; color: #eafff3; border-radius: 999px;
        background: linear-gradient(135deg, #0d4a36, #083326);
        border: 1px solid rgba(47,206,148,.4);
        box-shadow: 0 12px 32px -10px rgba(4,40,28,.55);
        padding: 8px 16px; font: 600 13px/1.5 var(--cd-font); letter-spacing: .02em;
        pointer-events: none; opacity: 0;
        transition: opacity .2s ease, transform .2s ease; }
      .cd-toast.cd-show { opacity: 1; transform: translateX(-50%) translateY(0); }
      @media (prefers-reduced-motion: reduce) {
        .cd-box *, .cd-toast { transition: none !important; }
        button:hover { transform: none; }
        .cd-toast { transform: translateX(-50%); }
      }
    </style>
    <div id="cd-root"></div><div id="cd-toast" class="cd-toast" role="status" aria-live="polite"></div>`;
  const root = shadow.getElementById('cd-root');
  (document.body || document.documentElement).appendChild(host);
  ensurePageStyle();

  function closeBox() { root.innerHTML = ''; }

  const toastEl = shadow.getElementById('cd-toast');
  let toastTimer = null;
  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.add('cd-show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.remove('cd-show'), 1600);
  }

  function toggleSelectionToolbar() {
    state.selectionToolbar = !state.selectionToolbar;
    if (typeof GM_setValue === 'function') GM_setValue('selectionToolbar', state.selectionToolbar);
    if (!state.selectionToolbar && root.querySelector('.cd-toolbar')) closeBox();
    showToast('选中工具条已' + (state.selectionToolbar ? '开启' : '关闭') + '（Alt+Shift+D 切换）');
  }

  function showBox(html, x, y) {
    closeBox();
    const box = document.createElement('div');
    box.className = 'cd-box';
    box.innerHTML = html;
    root.appendChild(box);
    const w = box.offsetWidth, h = box.offsetHeight;
    box.style.left = Math.max(4, Math.min(x ?? (innerWidth - w) / 2, innerWidth - w - 4)) + 'px';
    box.style.top = Math.max(4, Math.min(y ?? (innerHeight - h) / 3, innerHeight - h - 4)) + 'px';
    return box;
  }

  function escapeHtml(s) {
    return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); return true; } catch {
      const ta = document.createElement('textarea');
      ta.value = text; document.body.appendChild(ta); ta.select();
      let ok = false;
      try { ok = document.execCommand('copy'); } catch { ok = false; }
      ta.remove();
      return ok;
    }
  }

  // 线性小图标（currentColor，跟随按钮配色；无 emoji）
  const ICONS = {
    copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="2.5"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
    check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>',
    undo: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 2.6-6.4L3 8"/><path d="M3 3v5h5"/></svg>',
    eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>',
    unlock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2.5"/><path d="M8 11V7a4 4 0 0 1 7.7-1.5"/></svg>',
  };
  function btnContent(icon, text) {
    return (icon ? ICONS[icon] : '') + '<span>' + escapeHtml(text) + '</span>';
  }
  // 复制反馈：按钮变翡翠实心「✓ 已复制」，1.6s 后还原
  function copyFeedback(btn, ok, restoreHtml, copiedClass) {
    btn.innerHTML = btnContent(ok ? 'check' : null, ok ? '已复制' : '复制失败');
    btn.classList.add(ok ? copiedClass : 'cdx-failed');
    btn.setAttribute('aria-live', 'polite');
    setTimeout(() => {
      btn.innerHTML = restoreHtml;
      btn.classList.remove(copiedClass, 'cdx-failed');
    }, 1600);
  }

  function showResult(title, plain, x, y) {
    plain = applyMagnetHead(plain);
    const isLink = /^(https?:\/\/|magnet:\?|ed2k:\/\/|thunder:\/\/|ftp:\/\/)/i.test(plain.trim());
    const box = showBox(`
      <div class="cd-title">${escapeHtml(title)}</div>
      <div class="cd-plain">${escapeHtml(plain)}</div>
      <div class="cd-row">
        <button data-act="copy" class="cd-primary">${btnContent('copy', '复制')}</button>
        ${isLink ? '<button data-act="open">打开链接</button>' : ''}
        <button data-act="close">关闭</button>
      </div>`, x, y);
    box.addEventListener('click', async (e) => {
      const btn = e.target.closest && e.target.closest('button');
      const act = btn && btn.dataset.act;
      if (act === 'copy') copyFeedback(btn, await copyText(plain), btnContent('copy', '复制'), 'cd-copied');
      if (act === 'open') window.open(plain.trim(), '_blank', 'noopener');
      if (act === 'close') closeBox();
    });
  }

  function showDecodeResult(result, x, y) {
    if (!result) { showResult('未能识别', '这段文本不像百家姓暗号 / 核心价值观 / 与佛论禅密文，或解密失败。', x, y); return; }
    if (result.plain === null) {
      showResult(TYPES[result.type].label + ' · 解密失败',
        '已识别为' + TYPES[result.type].label + '密文，但用默认密钥解不开，' +
        '多半是对方用了自定义口令（箴言），需向对方索取口令后在原站解密。', x, y);
      return;
    }
    showResult(TYPES[result.type].label + ' · 解密结果', result.plain, x, y);
  }

  document.addEventListener('click', (e) => {
    if (!host.contains(e.target) && root.innerHTML) {
      // 点击页面空白处关闭弹窗（徽标/工具条点击在各自处理里 stopPropagation）
      if (!e.target.closest || !e.target.closest('.cipher-decoder-badge')) closeBox();
    }
  }, true);

  // ---------- 页面自动识别 ----------
  const BJX_CLASS = [...BJX_SURNAMES].join('');
  const FOYUE_CLASS = [...new Set(FOYUE_CHARS + FOYUE_ESCAPE)].join('');
  const FOYUE2_CLASS = [...FOYUE2_CHARS].join('');
  const TAKURON_CLASS = [...new Set(TAKURON_CHARS)].join('');
  // 佛曰：前缀有两套：原版 V1 咒字与加密版（佛又曰同算法）佛字，
  // 正则取并集，validateMatch 内依次试解判定实际类型。
  const FOYUE_ANY_CLASS = [...new Set(FOYUE_CHARS + FOYUE_ESCAPE + TAKURON_CHARS)].join('');
  const PATTERNS = [
    { type: 'foyue2', re: new RegExp('如是我闻[:：][' + FOYUE2_CLASS + ']{32,}', 'g') },
    { type: 'foyouyue', re: new RegExp('佛又曰[:：][' + TAKURON_CLASS + ']{22,}', 'g') },
    { type: 'foyue', re: new RegExp('佛曰[:：][' + FOYUE_ANY_CLASS + ']{12,}', 'g') },
    { type: 'cv', re: /(?:富强|民主|文明|和谐|自由|平等|公正|法治|爱国|敬业|诚信|友善){6,}/g },
    { type: 'bjx', re: new RegExp('[' + BJX_CLASS + ']{16,}', 'g') },
  ];
  const MAX_NODES = 3000;
  const MAX_BADGES = 200;
  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEXTAREA', 'TITLE', 'CODE', 'PRE']);

  function validateMatch(type, text) {
    if (type === 'foyue2') {
      // 正文须为 16 的倍数（AES 分组）；解不出（损坏/截断）给失败态
      const bodyLen = [...text.replace(/^如是我闻[:：]/, '')].length;
      if (bodyLen % 16 !== 0) return null;
      try {
        const plain = TYPES.foyue2.decode(text);
        return isPrintableText(plain) ? { type, plain: applyMagnetHead(plain) } : { type, plain: null };
      } catch { return { type, plain: null }; }
    }
    if (type === 'foyouyue') {
      // base64 去头 10 字后正文长 %4==2；解不出多为自定义口令，给失败态
      const bodyLen = [...text.replace(/^佛又曰[:：]/, '')].length;
      if ((bodyLen + 10) % 4 !== 0) return null;
      try {
        const plain = TYPES.foyouyue.decode(text);
        return isPrintableText(plain) ? { type, plain: applyMagnetHead(plain) } : { type, plain: null };
      } catch { return { type, plain: null }; }
    }
    if (type === 'foyue') {
      try {
        const plain = TYPES.foyue.decode(text);
        if (isPrintableText(plain)) return { type, plain: applyMagnetHead(plain) };
      } catch { /* 再试佛曰加密版 */ }
      const body = text.replace(/^佛曰[:：]/, '');
      const isTakuronBody = [...body].every((c) => TAKURON_REVERSE.has(c)) &&
        ([...body].length + 10) % 4 === 0;
      if (!isTakuronBody) return null;
      try {
        const plain = TYPES.foyuex.decode(text);
        return isPrintableText(plain)
          ? { type: 'foyuex', plain: applyMagnetHead(plain) }
          : { type: 'foyuex', plain: null };
      } catch { return { type: 'foyuex', plain: null }; }
    }
    if (type === 'cv') {
      try {
        const plain = cvDecode(text);
        return isPrintableText(plain) ? { type, plain: applyMagnetHead(plain) } : null;
      } catch { return null; }
    }
    try {
      const plain = bjxDecode(text);
      return looksLikeLinkOrText(plain) ? { type, plain: applyMagnetHead(plain) } : null;
    } catch { return null; }
  }

  // shortText：极窄屏（≤380px）只显示短文案，完整文案进 aria-label/title
  function makeSmallButton(text, title, onClick, icon, extraClass, shortText) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'cipher-decoder-btn cdx-btn' + (extraClass ? ' ' + extraClass : '');
    btn.innerHTML = shortText
      ? (icon ? ICONS[icon] : '') + '<span class="cdx-txt-full">' + escapeHtml(text) +
        '</span><span class="cdx-txt-short">' + escapeHtml(shortText) + '</span>'
      : btnContent(icon, text);
    if (shortText) btn.setAttribute('aria-label', text);
    if (title) btn.title = title;
    btn.addEventListener('click', (e) => {
      e.preventDefault(); e.stopPropagation();
      onClick(btn);
    });
    return btn;
  }

  function makeCopyButton(plain) {
    return makeSmallButton('复制', '复制解密结果', async (btn) => {
      copyFeedback(btn, await copyText(plain), btnContent('copy', '复制'), 'cdx-copied');
    }, 'copy', 'cdx-primary');
  }

  const HIT_LABELS = {
    bjx: '百家姓解密', cv: '核心价值观', foyue: '佛曰解密',
    magnet: '磁力链接', 'bare-hash': '磁力链接', foyue2: '如是我闻解密',
    foyouyue: '佛又曰解密', foyuex: '佛曰解密',
  };
  // 极窄屏（≤380px）标签短文案，CSS 切换显示，完整名留 title
  const HIT_LABELS_SHORT = {
    bjx: '百家姓', cv: '价值观', foyue: '佛曰',
    magnet: '磁力', 'bare-hash': '磁力', foyue2: '如是我闻',
    foyouyue: '佛又曰', foyuex: '佛曰',
  };
  // 切换按钮 title 里的原文全称（按钮文案只放短名省宽度）
  const ORIGINAL_NAMES = {
    bjx: '百家姓暗号', cv: '核心价值观密文', foyue: '佛曰密文',
    magnet: '磁力文本', 'bare-hash': '磁力哈希', foyue2: '如是我闻密文',
    foyouyue: '佛又曰密文', foyuex: '佛曰密文（加密版）',
  };

  // 形态判定：密文独立成段（前后只有空白/标点，或一侧为空、另一侧
  // 是短标签如「安装链接：」）用整宽长条；嵌在句子中间用紧凑胶囊，
  // 不撑爆段落。before/after 为同一文本节点内命中前后的文本。
  function hitLayout(before, after) {
    const strip = (s) => s.replace(/[\s　，。、；：:·…—\-()（）【】[\]"'“”‘’]/g, '');
    const b = strip(before), a = strip(after);
    if (!b && !a) return 'block';
    if (!a && b.length <= 8) return 'block'; // 「资源：<密文>」
    if (!b && a.length <= 2) return 'block'; // 「<密文>。」类收尾
    return 'inline';
  }

  function isLinkText(s) {
    return /^(https?:\/\/|magnet:\?|ed2k:\/\/|thunder:\/\/|ftp:\/\/)/i.test(s.trim());
  }

  // 一个命中（密文/明文磁力/裸哈希）的就地渲染容器。
  // hit: {type, original, plain}；plain 为明文（磁力已补火车头），
  // 解密失败时 plain 为 null（失败态）。layout: 'block' 整宽长条 /
  // 'inline' 句中胶囊（见 hitLayout）。
  function makeHitElement(hit, layout) {
    const wrap = document.createElement('span');
    wrap.dataset.original = hit.original;
    wrap.dataset.type = hit.type;
    wrap.dataset.layout = layout || 'inline';
    let showingOriginal = false;

    function plainEl() {
      const failed = hit.plain === null; // 解密失败（多为自定义口令）
      const asOriginal = showingOriginal;
      const text = asOriginal ? hit.original
        : failed ? '解密失败（可能为自定义口令）' : hit.plain;
      let el;
      if (!asOriginal && !failed && isLinkText(hit.plain)) {
        el = document.createElement('a');
        el.href = hit.plain.trim();
        el.target = '_blank';
        el.rel = 'noopener noreferrer';
      } else {
        el = document.createElement('span');
      }
      el.className = 'cipher-decoder-plain cdx-plain' +
        (asOriginal ? ' cipher-decoder-original cdx-is-original' : '') +
        (failed && !asOriginal ? ' cipher-decoder-failed' : '');
      el.textContent = text;
      el.title = failed && !asOriginal
        ? '已识别为' + (HIT_LABELS_SHORT[hit.type] || '') + '密文，默认密钥解不开，多半用了自定义口令（箴言）'
        : text; // 单行截断时悬停看全文（明文/原文随当前显示）
      return el;
    }

    function render() {
      wrap.innerHTML = '';
      if (!state.directMode && hit.type !== 'magnet' && hit.type !== 'bare-hash') {
        // 徽标模式：保留密文原文 + 翡翠徽标，点徽标弹窗（V2 同样走此路）
        wrap.className = 'cipher-decoder-hit';
        const span = document.createElement('span');
        span.className = 'cdx-original-text';
        span.textContent = hit.original;
        span.title = hit.original; // 徽标模式长密文单行截断，悬停看全文
        wrap.appendChild(span);
        const badge = makeSmallButton(
          HIT_LABELS[hit.type],
          hit.plain === null ? '解密失败，可能为自定义口令，点击查看说明' : '点击查看解密结果',
          (btn) => {
            const r = btn.getBoundingClientRect();
            showDecodeResult({ type: hit.type, plain: hit.plain }, r.left, r.bottom + 6);
          }, 'unlock');
        badge.classList.remove('cdx-btn');
        badge.classList.add('cipher-decoder-badge', 'cdx-badge');
        wrap.appendChild(badge);
        return;
      }
      // 直接模式两段式：明文内框 / 操作（复制+切换）。无左侧类型标签，
      // 类型整合进切换按钮：明文态「还原百家姓」类（点看原文密文），
      // 原文态「解密」（2 字最短，与还原X 成对，磁力亦然 title 说明）。
      // 明文磁力/裸哈希在两种模式下都直接显示补全结果；
      // 解密失败（plain:null，多为自定义口令）用琥珀警示底，
      // 框内明示失败，复制按钮复制密文原文。
      const failed = hit.plain === null;
      wrap.className = 'cipher-decoder-hit cdx cdx-' + wrap.dataset.layout +
        (failed ? ' cdx-warn' : '');
      wrap.appendChild(plainEl());
      const actions = document.createElement('span');
      actions.className = 'cdx-actions';
      {
        actions.appendChild(makeCopyButton(failed ? hit.original : hit.plain));
        if (hit.original !== hit.plain) {
          const typeName = HIT_LABELS_SHORT[hit.type] || '原文';
          const toggle = makeSmallButton(
            showingOriginal ? '解密' : '还原' + typeName,
            showingOriginal
              ? (hit.type === 'magnet' || hit.type === 'bare-hash'
                ? '显示补全后的磁力链接' : '显示解密明文')
              : '查看原文' + (ORIGINAL_NAMES[hit.type] || '文本'),
            () => { showingOriginal = !showingOriginal; render(); },
            showingOriginal ? 'unlock' : 'undo', null,
            showingOriginal ? null : '还原');
          toggle.classList.add('cipher-decoder-toggle');
          actions.appendChild(toggle);
        }
      }
      wrap.appendChild(actions);
    }
    render();
    hitRenderers.push(render);
    return wrap;
  }

  function scanTextNode(node) {
    const text = node.nodeValue;
    if (!text || text.length < 12) return;
    const hits = [];
    for (const { type, re } of PATTERNS) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(text)) !== null) {
        if (hits.some((h) => m.index < h.end && m.index + m[0].length > h.start)) continue;
        const result = validateMatch(type, m[0]);
        if (result) hits.push({ start: m.index, end: m.index + m[0].length, type: result.type, original: m[0], plain: result.plain });
        if (state.badgeCount + hits.length >= MAX_BADGES) break;
      }
    }
    // 明文磁力 + 裸哈希（上下文：本节点文本；父元素较短时一并参考，
    // 如「磁力：<br>哈希」分节点的情况；<a href="magnet:"> 内文本已在
    // scanPage 的 acceptNode 里跳过，不重复标注）
    const parent = node.parentElement;
    const parentText = parent && parent.tagName !== 'BODY' && parent.textContent.length <= 500
      ? parent.textContent : text;
    for (const mh of findMagnetHits(text, parentText)) {
      if (hits.some((h) => mh.start < h.end && mh.end > h.start)) continue;
      hits.push({ start: mh.start, end: mh.end, type: mh.kind, original: mh.original, plain: mh.plain });
      if (state.badgeCount + hits.length >= MAX_BADGES) break;
    }
    if (!hits.length) return;
    hits.sort((a, b) => a.start - b.start);
    const frag = document.createDocumentFragment();
    let pos = 0;
    hits.forEach((hit, i) => {
      frag.appendChild(document.createTextNode(text.slice(pos, hit.start)));
      const before = text.slice(i ? hits[i - 1].end : 0, hit.start);
      const after = text.slice(hit.end, i + 1 < hits.length ? hits[i + 1].start : text.length);
      frag.appendChild(makeHitElement(hit, hitLayout(before, after)));
      state.badgeCount++;
      pos = hit.end;
    });
    frag.appendChild(document.createTextNode(text.slice(pos)));
    node.parentNode.replaceChild(frag, node);
  }


  /* ---------- 隐藏内容显形（v0.6） ----------
   * 论坛两种「防君子」写法：
   * 1. emoji/表情图/句号等小字符携带超链接（多为网盘分享），
   *    观众找不到也点不准 → 原链接后补一枚胶囊：网盘名（可点跳转）
   *    + 提取码 + 复制按钮，原字符保留不动。
   * 2. 链接/密码写成与背景一致的颜色，选中才看得见 →
   *    按计算色与有效背景色的对比度判定（不硬编码颜色），
   *    琥珀底+虚线下划线显形，短文本附复制按钮，URL 可点。
   * 只处理带内联 color/font[color] 的元素（论坛作者写法），
   * 避免全页逐节点算样式；签名等正常灰字对比度足够，不误报。 */
  const PAN_HOSTS = [
    [/pan\.baidu\.com$/, '百度网盘'], [/pan\.quark\.cn$/, '夸克网盘'],
    [/aliyundrive\.com$|alipan\.com$/, '阿里云盘'], [/cloud\.189\.cn$/, '天翼云盘'],
    [/123pan\.com$|123684\.com$|123865\.com$|123912\.com$|123592\.com$/, '123云盘'],
    [/lanzou[a-z]*\.(com|cn)$/, '蓝奏云'], [/drive\.uc\.cn$/, 'UC网盘'],
    [/caiyun\.139\.com$|yun\.139\.com$/, '移动云盘'], [/pan\.xunlei\.com$/, '迅雷云盘'],
    [/mega\.nz$/, 'MEGA'], [/drive\.google\.com$/, 'Google Drive'],
  ];
  function panName(hostname) {
    for (const [re, name] of PAN_HOSTS) if (re.test(hostname)) return name;
    return null;
  }
  function parseRgb(str) {
    const m = /rgba?\(([^)]+)\)/.exec(str || '');
    if (!m) return null;
    const parts = m[1].split(',').map((x) => parseFloat(x));
    if (parts.length >= 4 && parts[3] === 0) return 'transparent';
    return parts.slice(0, 3);
  }
  function luminance([r, g, b]) {
    const f = (c) => { c /= 255; return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  }
  function contrastRatio(a, b) {
    const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (hi + 0.05) / (lo + 0.05);
  }
  function effectiveBg(el) {
    for (let n = el; n; n = n.parentElement) {
      const bg = parseRgb(getComputedStyle(n).backgroundColor);
      if (Array.isArray(bg)) return bg;
    }
    return [255, 255, 255];
  }
  function copyBtn(text, label) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'cdx-btn';
    btn.textContent = label || '复制';
    btn.addEventListener('click', async (e) => {
      e.preventDefault(); e.stopPropagation();
      const ok = await copyText(text);
      btn.textContent = ok ? '✓ 已复制' : '复制失败';
      setTimeout(() => { btn.textContent = label || '复制'; }, 1600);
    });
    return btn;
  }
  function revealTinyLinks(rootNode) {
    const anchors = (rootNode || document.body).querySelectorAll('a[href]');
    let done = 0;
    for (const a of anchors) {
      if (done >= 100) break;
      if (a.dataset.cdxChip || a.closest('.cdx-chip, .cdx')) continue;
      const text = (a.textContent || '').trim();
      // 小字符链接：文字 ≤2 字（句号/emoji）或纯表情图无文字
      if (text.length > 2) continue;
      let url;
      try { url = new URL(a.href); } catch { continue; }
      if (!/^https?:$/.test(url.protocol)) continue;
      if (/\.(jpe?g|png|gif|webp|bmp|svg|ico)$/i.test(url.pathname)) continue;
      const pan = panName(url.hostname);
      // 非网盘的外链小字符也补胶囊（域名），同站小链接（楼层/导航）不碰
      if (!pan && url.hostname === location.hostname) continue;
      a.dataset.cdxChip = '1';
      const chip = document.createElement('span');
      chip.className = 'cdx-chip';
      chip.title = '小字符隐藏的链接：' + url.href;
      const link = document.createElement('a');
      link.href = url.href; link.target = '_blank'; link.rel = 'noopener noreferrer';
      link.textContent = (pan || url.hostname) + ' ↗';
      chip.appendChild(link);
      const pwd = url.searchParams.get('pwd');
      if (pwd) {
        const p = document.createElement('span');
        p.className = 'cdx-pwd';
        p.textContent = '提取码 ' + pwd;
        chip.appendChild(p);
      }
      chip.appendChild(copyBtn(url.href));
      a.after(chip);
      done++;
    }
  }
  function revealCamouflaged(rootNode) {
    const els = (rootNode || document.body)
      .querySelectorAll('[style*="color"], font[color]');
    let done = 0;
    for (const el of els) {
      if (done >= 100) break;
      if (el.dataset.cdxReveal || el.closest('.cdx, .cdx-chip')) continue;
      const text = (el.textContent || '').trim();
      if (!text || text.length > 500) continue;
      if (el.querySelector('a, img, table')) continue; // 只处理纯文字块
      const color = parseRgb(getComputedStyle(el).color);
      const hidden = color === 'transparent' ||
        (Array.isArray(color) && contrastRatio(color, effectiveBg(el)) < 1.6);
      if (!hidden) continue;
      el.dataset.cdxReveal = '1';
      el.classList.add('cdx-chip', 'cdx-reveal-chip');
      el.title = '隐藏文字（原与背景同色，已显形）';
      if (text.length <= 64) el.appendChild(copyBtn(text));
      done++;
    }
  }
  // 显形只在福利吧系站点启用：X/Google 等站的小链接与同色判定会误伤
  // 正常 UI（头像/图标链接、深色元素），磁力与解密不受此限、全站可用。
  const REVEAL_SITE = /(^|\.)(wnflb|fuli|fuliba)[a-z0-9-]*\./i;
  function revealHiddenContent(rootNode) {
    if (!state.revealHidden || !document.body) return;
    if (!REVEAL_SITE.test(location.hostname)) return;
    ensurePageStyle();
    try { revealTinyLinks(rootNode); } catch { /* 单类失败不影响解密 */ }
    try { revealCamouflaged(rootNode); } catch { /* 同上 */ }
  }

  function scanPage(rootNode) {
    if (!state.autoDetect || state.badgeCount >= MAX_BADGES) { revealHiddenContent(rootNode || document.body); return; }
    const walker = document.createTreeWalker(rootNode || document.body, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        const parent = node.parentElement;
        if (!parent || SKIP_TAGS.has(parent.tagName)) return NodeFilter.FILTER_REJECT;
        if (parent.closest('.cipher-decoder-hit, .cipher-decoder-badge, .cipher-decoder-btn, a, button, [contenteditable]')) {
          return NodeFilter.FILTER_REJECT;
        }
        return NodeFilter.FILTER_ACCEPT;
      },
    });
    const nodes = [];
    let node;
    while ((node = walker.nextNode()) && nodes.length < MAX_NODES) nodes.push(node);
    for (const n of nodes) {
      if (state.badgeCount >= MAX_BADGES) break;
      if (n.isConnected) scanTextNode(n);
    }
    revealHiddenContent(rootNode || document.body);
  }

  let scanTimer = null;
  const observer = new MutationObserver((mutations) => {
    if (!state.autoDetect) return;
    const relevant = mutations.some((mu) => [...mu.addedNodes].some(
      (n) => n.nodeType === 1 && n !== host && !n.classList?.contains('cipher-decoder-badge') &&
             !n.classList?.contains('cipher-decoder-btn') &&
             !n.classList?.contains('cipher-decoder-hit') &&
             !n.classList?.contains('cdx-chip') && !n.classList?.contains('cdx-reveal-chip')));
    if (!relevant) return;
    clearTimeout(scanTimer);
    scanTimer = setTimeout(() => scanPage(document.body), 800);
  });

  // ---------- 选中文本浮动工具条（默认关闭，Alt+Shift+D 开关） ----------
  // 选 Alt+Shift+D：避开 Ctrl+Shift+D（收藏全部标签页）、Alt+D（地址栏）、
  // Ctrl+Alt+D（部分输入法/桌面环境占用）；输入框内不触发，防打字误触。
  document.addEventListener('keydown', (e) => {
    if (e.repeat || e.ctrlKey || e.metaKey || !e.altKey || !e.shiftKey || e.code !== 'KeyD') return;
    const t = e.target;
    if (t && t.closest && t.closest('textarea, input, select, [contenteditable]')) return;
    e.preventDefault();
    toggleSelectionToolbar();
  });

  document.addEventListener('mouseup', () => {
    if (!state.selectionToolbar) return;
    setTimeout(() => {
      const sel = window.getSelection();
      const text = sel ? sel.toString().trim() : '';
      if (!text || text.length < 4) return;
      const anchor = sel.anchorNode && sel.anchorNode.parentElement;
      if (anchor && anchor.closest('textarea, input, [contenteditable]')) return; // 输入框走发帖辅助
      const rect = sel.getRangeAt(0).getBoundingClientRect();
      const box = showBox(`
        <div class="cd-toolbar">
          <button data-act="decode" class="cd-primary">解密</button>
          <button data-enc="bjx">→百家姓</button>
          <button data-enc="cv">→核心价值观</button>
          <button data-enc="foyue">→佛曰</button>
          <button data-enc="foyue2">→如是我闻</button>
          <button data-enc="foyouyue">→佛又曰</button>
        </div>`, rect.left, rect.bottom + 6);
      box.addEventListener('click', (e) => {
        if (e.target.dataset.act === 'decode') {
          showDecodeResult(tryDecodeAny(text), rect.left, rect.bottom + 6);
        } else if (e.target.dataset.enc) {
          const type = e.target.dataset.enc;
          showResult(TYPES[type].label + ' · 加密结果', encodeAny(type, text), rect.left, rect.bottom + 6);
        }
      });
    }, 10);
  });

  // ---------- 发帖辅助 ----------
  let fab = null;
  let activeEditor = null;

  function isEditor(el) {
    return el && (el.tagName === 'TEXTAREA' ||
      (el.isContentEditable && el.getAttribute('contenteditable') !== 'false'));
  }

  function hideFab() { if (fab) { fab.remove(); fab = null; } }

  document.addEventListener('focusin', (e) => {
    if (!isEditor(e.target)) return;
    activeEditor = e.target;
    hideFab();
    fab = document.createElement('button');
    fab.type = 'button';
    fab.innerHTML = btnContent('unlock', '密文转换');
    fab.className = 'cipher-decoder-badge cdx-fab';
    // 非常用功能：固定屏幕左下角低调待命（.cdx-fab 半透明、hover 恢复），
    // 不跟随输入框挡正文/编辑区；z-index 低于弹窗面板，展开框盖得住它。
    ensurePageStyle();
    fab.addEventListener('mousedown', (ev) => { ev.preventDefault(); openConvertPanel(activeEditor); });
    document.body.appendChild(fab);
  });

  document.addEventListener('focusout', () => setTimeout(() => {
    if (!isEditor(document.activeElement)) hideFab();
  }, 200));

  function editorSelection(editor) {
    if (editor.tagName === 'TEXTAREA') {
      const { selectionStart: s, selectionEnd: e, value } = editor;
      return s !== e ? { text: value.slice(s, e), start: s, end: e } : { text: value, start: 0, end: value.length };
    }
    const sel = window.getSelection();
    if (sel && !sel.isCollapsed && editor.contains(sel.anchorNode)) {
      return { text: sel.toString(), range: sel.getRangeAt(0).cloneRange() };
    }
    return { text: editor.innerText, range: null };
  }

  function replaceEditorText(editor, selInfo, newText) {
    if (editor.tagName === 'TEXTAREA') {
      editor.focus();
      editor.setRangeText(newText, selInfo.start, selInfo.end, 'select');
    } else {
      editor.focus();
      const sel = window.getSelection();
      if (selInfo.range) { sel.removeAllRanges(); sel.addRange(selInfo.range); }
      else { sel.selectAllChildren(editor); }
      if (!document.execCommand('insertText', false, newText)) {
        const range = sel.getRangeAt(0);
        range.deleteContents();
        range.insertNode(document.createTextNode(newText));
      }
    }
    editor.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: newText }));
    editor.dispatchEvent(new Event('change', { bubbles: true }));
  }

  function openConvertPanel(editor) {
    const selInfo = editorSelection(editor);
    const box = showBox(`
      <div class="cd-title">密文转换（${selInfo.text === (editor.value ?? editor.innerText) ? '全文' : '选中部分'}）</div>
      <div class="cd-row">
        <select id="cd-type">
          <option value="auto">自动判型解密</option>
          <option value="bjx">百家姓暗号</option>
          <option value="cv">核心价值观</option>
          <option value="foyue">佛曰</option>
          <option value="foyue2">如是我闻</option>
          <option value="foyouyue">佛又曰</option>
          <option value="foyuex">佛曰（加密版）</option>
        </select>
        <button data-act="decode" class="cd-primary">解密替换</button>
        <button data-act="encode">加密替换</button>
        <button data-act="close">取消</button>
      </div>
      <div class="cd-plain">${escapeHtml(selInfo.text.slice(0, 300))}${selInfo.text.length > 300 ? '…' : ''}</div>`);
    // 转换框锚定左下角、按钮上方向上展开（max-width 已含 92vw 上限，不溢出）
    box.style.left = '12px';
    box.style.top = 'auto';
    box.style.bottom = '48px';
    box.addEventListener('click', (e) => {
      const act = e.target.dataset && e.target.dataset.act;
      if (!act) return;
      if (act === 'close') { closeBox(); return; }
      const type = box.querySelector('#cd-type').value;
      try {
        let result;
        if (act === 'decode') {
          if (type === 'auto') {
            const r = tryDecodeAny(selInfo.text);
            if (r && r.plain !== null) result = r.plain;
            else if (completeMagnetHead(selInfo.text)) result = completeMagnetHead(selInfo.text);
            else throw new Error(r ? '解密失败，可能为自定义口令' : '未能识别密文类型');
          } else {
            result = applyMagnetHead(TYPES[type].decode(selInfo.text.trim()));
          }
        } else {
          if (type === 'auto') throw new Error('加密请选择具体类型');
          result = encodeAny(type, selInfo.text);
        }
        replaceEditorText(editor, selInfo, result);
        closeBox();
      } catch (err) {
        showResult('转换失败', String(err.message || err));
      }
    });
  }

  // ---------- 手动转换面板 ----------
  function openManualPanel() {
    const box = showBox(`
      <div class="cd-title">密文转换</div>
      <textarea id="cd-input" placeholder="粘贴明文或密文"></textarea>
      <div class="cd-row">
        <button data-act="decode" class="cd-primary">自动解密</button>
        <button data-enc="bjx">→百家姓</button>
        <button data-enc="cv">→核心价值观</button>
        <button data-enc="foyue">→佛曰</button>
        <button data-enc="foyue2">→如是我闻</button>
        <button data-enc="foyouyue">→佛又曰</button>
        <button data-act="close">关闭</button>
      </div>
      <div class="cd-plain" id="cd-output" style="display:none"></div>`);
    const input = box.querySelector('#cd-input');
    const output = box.querySelector('#cd-output');
    input.focus();
    box.addEventListener('click', async (e) => {
      const act = e.target.dataset && e.target.dataset.act;
      const enc = e.target.dataset && e.target.dataset.enc;
      if (act === 'close') { closeBox(); return; }
      if (!act && !enc) return;
      let result;
      try {
        if (act === 'decode') {
          const r = tryDecodeAny(input.value);
          if (!r && completeMagnetHead(input.value)) result = completeMagnetHead(input.value);
          else if (!r) throw new Error('未能识别密文类型');
          else result = r.plain === null ? '（解密失败，可能为自定义口令）' : r.plain;
        } else {
          result = encodeAny(enc, input.value);
        }
      } catch (err) {
        result = '转换失败：' + (err.message || err);
      }
      output.style.display = 'block';
      output.textContent = result;
      await copyText(result);
    });
  }

  // ---------- 菜单与启动 ----------
  if (typeof GM_registerMenuCommand === 'function') {
    GM_registerMenuCommand('手动转换面板', openManualPanel);
    GM_registerMenuCommand('显示模式：' + (state.directMode ? '直接解密（点击切徽标）' : '徽标（点击切直接解密）'), () => {
      state.directMode = !state.directMode;
      if (typeof GM_setValue === 'function') GM_setValue('directMode', state.directMode);
      for (const render of hitRenderers) render();
      showResult('显示模式已切换', state.directMode
        ? '直接解密：密文就地显示为明文组件，可点「还原百家姓」类按钮看原文、点「解密」恢复。'
        : '徽标模式：保留密文，点徽标弹窗查看明文。');
    });
    GM_registerMenuCommand('选中工具条：' + (state.selectionToolbar ? '开（点击关闭）' : '关（点击开启，Alt+Shift+D）'),
      toggleSelectionToolbar);
    GM_registerMenuCommand('隐藏内容显形：' + (state.revealHidden ? '开（点击关闭）' : '关（点击开启）'), () => {
      state.revealHidden = !state.revealHidden;
      if (typeof GM_setValue === 'function') GM_setValue('revealHidden', state.revealHidden);
      showToast('隐藏内容显形已' + (state.revealHidden ? '开启，刷新页面生效' : '关闭，刷新页面生效'));
      if (state.revealHidden) revealHiddenContent(document.body);
    });
    GM_registerMenuCommand('自动识别：' + (state.autoDetect ? '开（点击关闭）' : '关（点击开启）'), () => {
      state.autoDetect = !state.autoDetect;
      if (typeof GM_setValue === 'function') GM_setValue('autoDetect', state.autoDetect);
      if (state.autoDetect) scanPage(document.body);
      showResult('自动识别已' + (state.autoDetect ? '开启' : '关闭'),
        state.autoDetect ? '正在扫描当前页面密文。' : '已停止自动扫描（已标注徽标保留，刷新后消失）。');
    });
  }

  if (document.body) {
    scanPage(document.body);
    observer.observe(document.body, { childList: true, subtree: true });
  }
})();
