// ==UserScript==
// @name         百家姓暗号·核心价值观·佛曰 就地解密
// @name:en      Cipher Decoder (Baijiaxing / Core Values / Foyue)
// @namespace    loadingi.local
// @version      0.3.1
// @description  自动识别百家姓暗号、核心价值观、佛曰密文并直接就地解密（附复制按钮，可切回原文/徽标模式）；裸磁力哈希自动补全火车头 magnet:?xt=urn:btih: 并加复制按钮；选中文本工具条默认关闭（Alt+Shift+D 开关），发帖输入框可明文↔密文转换。纯本地计算，零外部请求。
// @description:en  Directly decode Baijiaxing / Core Values / Foyue ciphers in place with copy buttons; complete bare magnet hashes with the magnet:?xt=urn:btih: head; selection toolbar off by default (Alt+Shift+D to toggle), posting-box converter included. Fully local, no network requests.
// @author       loadingi
// @match        *://*/*
// @run-at       document-idle
// @grant        GM_registerMenuCommand
// @grant        GM_getValue
// @grant        GM_setValue
// @license      MIT
// ==/UserScript==

(function () {
  'use strict';

  /* ============================================================
   * 编解码层（纯函数，无 DOM 依赖，可在 Node 中测试）
   * 算法出处见 README：百家姓暗号 bjxah.com 对照表；
   * 核心价值观 sym233/core-values-encoder 原版；
   * 佛曰 V1 lersh/TudouCode（密钥/字表为互通必需的事实数据，
   * 代码为本脚本独立实现）。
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

  // ---------- 统一接口与判型 ----------
  const TYPES = {
    bjx: { label: '百家姓暗号', encode: bjxEncode, decode: bjxDecode },
    cv: { label: '核心价值观', encode: cvEncode, decode: cvDecode },
    foyue: {
      label: '佛曰',
      encode: (t) => '佛曰：' + foyueEncodeBody(t),
      decode: (t) => foyueDecodeBody(t.replace(/^佛曰[:：]/, '').replace(/\s+/g, '')),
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
    if (/^如是我闻[:：]/.test(t)) return { type: 'foyue2', plain: null };
    if (/^佛曰[:：]/.test(t)) {
      try { return { type: 'foyue', plain: applyMagnetHead(TYPES.foyue.decode(t)) }; } catch { return null; }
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
      foyueEncodeBody, foyueDecodeBody, tryDecodeAny, TYPES,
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
    badgeCount: 0,
  };
  const hitRenderers = []; // 已标注节点的重渲染函数（模式切换时用）

  const host = document.createElement('div');
  host.id = 'cipher-decoder-host';
  const shadow = host.attachShadow({ mode: 'open' });
  shadow.innerHTML = `
    <style>
      :host { all: initial; }
      .cd-box { position: fixed; z-index: 2147483647; background: #fff; color: #222;
        border: 1px solid #ccc; border-radius: 8px; box-shadow: 0 4px 24px rgba(0,0,0,.25);
        font: 14px/1.5 system-ui, sans-serif; padding: 10px 12px; max-width: min(520px, 92vw); }
      .cd-title { font-weight: 600; margin-bottom: 6px; }
      .cd-plain { white-space: pre-wrap; word-break: break-all; background: #f6f6f6;
        border-radius: 6px; padding: 8px; max-height: 40vh; overflow: auto; }
      .cd-row { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 8px; }
      button { cursor: pointer; border: 1px solid #bbb; background: #fafafa; color: #222;
        border-radius: 6px; padding: 3px 10px; font: inherit; font-size: 13px; }
      button:hover { background: #eee; }
      textarea, select { font: inherit; font-size: 13px; }
      textarea { width: 100%; box-sizing: border-box; min-height: 70px; }
      .cd-toolbar { display: flex; gap: 4px; padding: 4px; }
      .cd-toast { position: fixed; left: 50%; bottom: 32px; transform: translateX(-50%);
        z-index: 2147483647; background: rgba(34,34,34,.92); color: #fff; border-radius: 8px;
        padding: 6px 14px; font: 13px/1.5 system-ui, sans-serif; pointer-events: none;
        opacity: 0; transition: opacity .2s; }
      .cd-toast.cd-show { opacity: 1; }
      .cd-fab { position: fixed; z-index: 2147483647; }
    </style>
    <div id="cd-root"></div><div id="cd-toast" class="cd-toast"></div>`;
  const root = shadow.getElementById('cd-root');
  (document.body || document.documentElement).appendChild(host);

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

  function showResult(title, plain, x, y) {
    plain = applyMagnetHead(plain);
    const isLink = /^(https?:\/\/|magnet:\?|ed2k:\/\/|thunder:\/\/|ftp:\/\/)/i.test(plain.trim());
    const box = showBox(`
      <div class="cd-title">${escapeHtml(title)}</div>
      <div class="cd-plain">${escapeHtml(plain)}</div>
      <div class="cd-row">
        <button data-act="copy">复制</button>
        ${isLink ? '<button data-act="open">打开链接</button>' : ''}
        <button data-act="close">关闭</button>
      </div>`, x, y);
    box.addEventListener('click', async (e) => {
      const act = e.target.dataset && e.target.dataset.act;
      if (act === 'copy') e.target.textContent = (await copyText(plain)) ? '已复制' : '复制失败';
      if (act === 'open') window.open(plain.trim(), '_blank', 'noopener');
      if (act === 'close') closeBox();
    });
  }

  function showDecodeResult(result, x, y) {
    if (!result) { showResult('未能识别', '这段文本不像百家姓暗号 / 核心价值观 / 佛曰密文，或解密失败。', x, y); return; }
    if (result.type === 'foyue2') {
      showResult('如是我闻（V2）', '识别为与佛论禅 V2 密文（压缩层），本脚本暂不支持解密。', x, y);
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
  const PATTERNS = [
    { type: 'foyue2', re: new RegExp('如是我闻[:：][' + FOYUE_CLASS + ']{8,}', 'g') },
    { type: 'foyue', re: new RegExp('佛曰[:：][' + FOYUE_CLASS + ']{12,}', 'g') },
    { type: 'cv', re: /(?:富强|民主|文明|和谐|自由|平等|公正|法治|爱国|敬业|诚信|友善){6,}/g },
    { type: 'bjx', re: new RegExp('[' + BJX_CLASS + ']{16,}', 'g') },
  ];
  const MAX_NODES = 3000;
  const MAX_BADGES = 200;
  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEXTAREA', 'TITLE', 'CODE', 'PRE']);

  function validateMatch(type, text) {
    if (type === 'foyue2') return { type, plain: null };
    if (type === 'foyue') {
      try {
        const plain = TYPES.foyue.decode(text);
        return isPrintableText(plain) ? { type, plain: applyMagnetHead(plain) } : null;
      } catch { return null; }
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

  const BTN_CSS = 'margin:0 2px;padding:0 6px;font-size:12px;line-height:1.6;' +
    'border:1px solid #c9a227;border-radius:8px;background:#fff8e1;color:#7a5c00;cursor:pointer;vertical-align:baseline;';

  function makeSmallButton(text, title, onClick) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'cipher-decoder-btn';
    btn.textContent = text;
    if (title) btn.title = title;
    btn.style.cssText = BTN_CSS;
    btn.addEventListener('click', (e) => {
      e.preventDefault(); e.stopPropagation();
      onClick(btn);
    });
    return btn;
  }

  function makeCopyButton(plain) {
    return makeSmallButton('复制', '复制解密结果', async (btn) => {
      btn.textContent = (await copyText(plain)) ? '已复制' : '复制失败';
      setTimeout(() => { btn.textContent = '复制'; }, 1500);
    });
  }

  function isLinkText(s) {
    return /^(https?:\/\/|magnet:\?|ed2k:\/\/|thunder:\/\/|ftp:\/\/)/i.test(s.trim());
  }

  // 一个命中（密文/明文磁力/裸哈希）的就地渲染容器。
  // hit: {type, original, plain}；plain 为明文（磁力已补火车头），
  // foyue2 的 plain 为 null（只提示）。
  function makeHitElement(hit) {
    const wrap = document.createElement('span');
    wrap.className = 'cipher-decoder-hit';
    wrap.dataset.original = hit.original;
    wrap.dataset.type = hit.type;
    let showingOriginal = false;

    function render() {
      wrap.innerHTML = '';
      if (hit.type === 'foyue2') {
        const span = document.createElement('span');
        span.textContent = hit.original;
        wrap.appendChild(span);
        const badge = makeSmallButton('如是我闻·V2', '与佛论禅 V2 暂不支持解密', (btn) => {
          const r = btn.getBoundingClientRect();
          showDecodeResult({ type: 'foyue2', plain: null }, r.left, r.bottom + 6);
        });
        badge.classList.add('cipher-decoder-badge');
        wrap.appendChild(badge);
        return;
      }
      if (!state.directMode && hit.type !== 'magnet' && hit.type !== 'bare-hash') {
        // 徽标模式：保留密文，点徽标弹窗
        const span = document.createElement('span');
        span.textContent = hit.original;
        wrap.appendChild(span);
        const badge = makeSmallButton('🔓' + TYPES[hit.type].label, '点击查看解密结果', (btn) => {
          const r = btn.getBoundingClientRect();
          showDecodeResult({ type: hit.type, plain: hit.plain }, r.left, r.bottom + 6);
        });
        badge.classList.add('cipher-decoder-badge');
        wrap.appendChild(badge);
        return;
      }
      // 直接模式（明文磁力/裸哈希在两种模式下都直接显示补全结果）
      if (showingOriginal) {
        const span = document.createElement('span');
        span.className = 'cipher-decoder-original';
        span.textContent = hit.original;
        wrap.appendChild(span);
      } else if (isLinkText(hit.plain)) {
        const a = document.createElement('a');
        a.className = 'cipher-decoder-plain';
        a.href = hit.plain.trim();
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.textContent = hit.plain;
        a.style.cssText = 'word-break:break-all;';
        wrap.appendChild(a);
      } else {
        const span = document.createElement('span');
        span.className = 'cipher-decoder-plain';
        span.textContent = hit.plain;
        wrap.appendChild(span);
      }
      wrap.appendChild(makeCopyButton(hit.plain));
      if (hit.original !== hit.plain) {
        const toggle = makeSmallButton(showingOriginal ? '解密' : '原文',
          showingOriginal ? '显示解密结果' : '查看原文（' + (TYPES[hit.type]?.label || '原始文本') + '）',
          () => { showingOriginal = !showingOriginal; render(); });
        toggle.classList.add('cipher-decoder-toggle');
        wrap.appendChild(toggle);
      }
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
        if (result) hits.push({ start: m.index, end: m.index + m[0].length, type, original: m[0], plain: result.plain });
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
    for (const hit of hits) {
      frag.appendChild(document.createTextNode(text.slice(pos, hit.start)));
      frag.appendChild(makeHitElement(hit));
      state.badgeCount++;
      pos = hit.end;
    }
    frag.appendChild(document.createTextNode(text.slice(pos)));
    node.parentNode.replaceChild(frag, node);
  }

  function scanPage(rootNode) {
    if (!state.autoDetect || state.badgeCount >= MAX_BADGES) return;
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
  }

  let scanTimer = null;
  const observer = new MutationObserver((mutations) => {
    if (!state.autoDetect) return;
    const relevant = mutations.some((mu) => [...mu.addedNodes].some(
      (n) => n.nodeType === 1 && n !== host && !n.classList?.contains('cipher-decoder-badge') &&
             !n.classList?.contains('cipher-decoder-btn') &&
             !n.classList?.contains('cipher-decoder-hit')));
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
          <button data-act="decode">解密</button>
          <button data-enc="bjx">→百家姓</button>
          <button data-enc="cv">→核心价值观</button>
          <button data-enc="foyue">→佛曰</button>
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
    fab.textContent = '密文转换';
    fab.className = 'cipher-decoder-badge';
    // 非常用功能：固定屏幕左下角低调待命，不跟随输入框挡正文/编辑区；
    // 半透明降低存在感（左下角常有返回顶部等元素），hover 恢复不透明。
    // z-index 低于弹窗面板（2147483647），展开框盖得住它。
    fab.style.cssText = 'position:fixed;left:12px;bottom:12px;z-index:2147483646;' +
      'padding:2px 10px;font-size:12px;opacity:.55;transition:opacity .15s;' +
      'border:1px solid #c9a227;border-radius:8px;background:#fff8e1;color:#7a5c00;cursor:pointer;';
    fab.addEventListener('mouseenter', () => { fab.style.opacity = '1'; });
    fab.addEventListener('mouseleave', () => { fab.style.opacity = '.55'; });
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
        </select>
        <button data-act="decode">解密替换</button>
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
            else throw new Error(r ? 'V2 暂不支持' : '未能识别密文类型');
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
        <button data-act="decode">自动解密</button>
        <button data-enc="bjx">→百家姓</button>
        <button data-enc="cv">→核心价值观</button>
        <button data-enc="foyue">→佛曰</button>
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
          else result = r.plain === null ? '（如是我闻 V2 暂不支持解密）' : r.plain;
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
        ? '直接解密：密文就地显示为明文，旁附复制按钮，可点「原文」切回。'
        : '徽标模式：保留密文，点徽标弹窗查看明文。');
    });
    GM_registerMenuCommand('选中工具条：' + (state.selectionToolbar ? '开（点击关闭）' : '关（点击开启，Alt+Shift+D）'),
      toggleSelectionToolbar);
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
